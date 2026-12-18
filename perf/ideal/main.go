// Command ideal measures how fast SQLite alone can take the writes of one
// createRecord: the same rows and indexes cocoon touches, against a copy of
// the seeded database, with nothing else. The gap between it and the server's
// write throughput is what cocoon can win.
//
//	ideal -db COPY.db -mode same|lean|group [-batch N] [-writers N] [-duration 10s]
//
// It writes to the database it is given. Never point it at one you want to
// keep.
package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"flag"
	"fmt"
	"log"
	mrand "math/rand/v2"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/cbor"
	"github.com/mattn/go-sqlite3"
)

// blockSizes are the blocks of one create on the seeded repos: the record,
// the MST nodes and the commit.
var blockSizes = []int{295, 47, 394, 442, 582, 176, 188}

type write struct {
	did, rkey, rev, recCID string
	rec                    []byte
	cids                   [][]byte // new blocks
	vals                   [][]byte
	dead                   [][]byte // blocks to delete: the last path and commit
	event                  []byte
}

type repo struct {
	mu   sync.Mutex
	did  string
	dead [][]byte
}

func main() {
	path := flag.String("db", "", "database to write to (a copy)")
	mode := flag.String("mode", "same", "same: cocoon's statements, prepared; lean: one statement per table; group: lean, with -batch writes per transaction")
	batch := flag.Int("batch", 16, "writes per transaction, for -mode group")
	writers := flag.Int("writers", 1, "goroutines, each with its own connection")
	dur := flag.Duration("duration", 10*time.Second, "how long to run")
	ckpt := flag.Int("autocheckpoint", 10000, "wal_autocheckpoint")
	pragmas := flag.String("pragmas", "", "SQL to run on each new connection, such as PRAGMA temp_store=MEMORY")
	setup := flag.String("setup", "", "SQL to run first, to try another schema")
	flag.Parse()

	sql.Register("ideal", &sqlite3.SQLiteDriver{ConnectHook: func(c *sqlite3.SQLiteConn) error {
		if _, err := c.Exec(*pragmas, nil); err != nil {
			return err
		}
		_, err := c.Exec("PRAGMA wal_autocheckpoint="+strconv.Itoa(*ckpt), nil)
		return err
	}})
	db, err := sql.Open("ideal", *path+"?_busy_timeout=10000&_txlock=immediate&_synchronous=NORMAL&_stmt_cache_size=128")
	if err != nil {
		log.Fatal(err)
	}
	db.SetMaxIdleConns(64)
	ctx := context.Background()
	if *setup != "" {
		if _, err := db.Exec(*setup); err != nil {
			log.Fatal(err)
		}
	}
	if _, err := db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		log.Fatal(err)
	}
	rows, err := db.Query("SELECT did FROM repos ORDER BY did LIMIT 200")
	if err != nil {
		log.Fatal(err)
	}
	var repos []*repo
	for rows.Next() {
		r := &repo{}
		if err := rows.Scan(&r.did); err != nil {
			log.Fatal(err)
		}
		repos = append(repos, r)
	}
	rows.Close()
	var seq int64
	if err := db.QueryRow("SELECT max(seq) FROM event_records").Scan(&seq); err != nil {
		log.Fatal(err)
	}
	var seqMu sync.Mutex // cocoon's persister lock: held from BEGIN to COMMIT
	var latMu sync.Mutex
	var lats []time.Duration
	n := 0
	start := time.Now()
	cpu0 := cpuTime()
	var wg sync.WaitGroup
	for w := range *writers {
		wg.Go(func() {
			r := mrand.New(mrand.NewPCG(uint64(w), 1))
			clock := atmos.NewTIDClock(uint(w))
			conn, err := db.Conn(ctx)
			if err != nil {
				log.Fatal(err)
			}
			defer conn.Close()
			for time.Since(start) < *dur {
				k := 1
				if *mode == "group" {
					k = *batch
				}
				ws := make([]*write, k)
				for i := range ws {
					ws[i] = newWrite(r, repos[r.IntN(len(repos))], clock)
				}
				t := time.Now()
				seqMu.Lock()
				tx, err := conn.BeginTx(ctx, nil)
				if err != nil {
					log.Fatal(err)
				}
				for _, w := range ws {
					seq++
					if *mode == "same" {
						err = same(tx, w, seq)
					} else {
						err = lean(tx, w, seq)
					}
					if err != nil {
						log.Fatal(err)
					}
				}
				if err := tx.Commit(); err != nil {
					log.Fatal(err)
				}
				seqMu.Unlock()
				d := time.Since(t)
				latMu.Lock()
				lats = append(lats, d)
				n += k
				latMu.Unlock()
			}
		})
	}
	wg.Wait()
	el := time.Since(start)
	sort.Slice(lats, func(i, j int) bool { return lats[i] < lats[j] })
	q := func(p float64) float64 { return float64(lats[int(float64(len(lats)-1)*p)].Microseconds()) / 1000 }
	label := *mode
	if *mode == "group" {
		label += "-" + strconv.Itoa(*batch)
	}
	fmt.Printf("%-9s writers=%d  %8.0f writes/s  tx p50 %.3f p99 %.3f max %.1f ms  cpu %.3f ms/write", label, *writers,
		float64(n)/el.Seconds(), q(.5), q(.99), q(1), float64((cpuTime()-cpu0).Microseconds())/1000/float64(n))
	if *ckpt == 0 { // the WAL holds every frame of the run
		if fi, err := os.Stat(*path + "-wal"); err == nil {
			fmt.Printf("  %.1f WAL pages/write", float64(fi.Size())/(4096+24)/float64(n))
		}
	}
	fmt.Println()
	os.Exit(0)
}

func cpuTime() time.Duration {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

func newWrite(r *mrand.Rand, rp *repo, clock *atmos.TIDClock) *write {
	w := &write{did: rp.did, rkey: clock.Next().String(), rev: clock.Next().String(), event: make([]byte, 3393)}
	_, _ = rand.Read(w.event)
	for _, n := range blockSizes {
		b := make([]byte, n)
		_, _ = rand.Read(b)
		w.vals = append(w.vals, b)
		w.cids = append(w.cids, cbor.ComputeCID(cbor.CodecDagCBOR, b).Bytes())
	}
	w.rec = w.vals[0]
	w.recCID = cbor.ComputeCID(cbor.CodecDagCBOR, w.rec).String()
	rp.mu.Lock()
	// The record stays; the path and commit are superseded by the next write.
	w.dead, rp.dead = rp.dead, w.cids[1:]
	rp.mu.Unlock()
	return w
}

// same runs the statements cocoon runs inside the write transaction, as of
// 288cb49, in order.
func same(tx *sql.Tx, w *write, seq int64) error {
	ex := func(q string, args ...any) error {
		_, err := tx.Exec(q, args...)
		return err
	}
	if err := insertBlocks(tx, w); err != nil {
		return err
	}
	if err := ex("SAVEPOINT a"); err != nil {
		return err
	}
	if err := ex("UPDATE records SET rkey = rkey WHERE 1 = 0"); err != nil {
		return err
	}
	var s1, s2, s3, s4 sql.NullString
	var b sql.NullBool
	if err := tx.QueryRow("SELECT did, nsid, rkey, complete, rev FROM public_blob_indices WHERE did = ?", w.did).Scan(&s1, &s2, &s3, &b, &s4); err != nil && err != sql.ErrNoRows {
		return err
	}
	var v []byte
	if err := tx.QueryRow("SELECT value FROM records WHERE did = ? AND nsid = ? AND rkey = ?", w.did, "app.bsky.feed.post", w.rkey).Scan(&v); err != nil && err != sql.ErrNoRows {
		return err
	}
	if err := ex("DELETE FROM public_blob_refs WHERE did = ? AND nsid = ? AND rkey = ?", w.did, "app.bsky.feed.post", w.rkey); err != nil {
		return err
	}
	if err := insertRecord(tx, w); err != nil {
		return err
	}
	if err := updateHead(tx, w); err != nil {
		return err
	}
	if err := ex("UPDATE public_blob_indices SET rev = (SELECT rev FROM repos WHERE repos.did = ?) WHERE did = ?", w.did, w.did); err != nil {
		return err
	}
	if err := ex("SAVEPOINT b"); err != nil {
		return err
	}
	for _, c := range w.dead {
		if err := ex("DELETE FROM blocks WHERE did = ? AND cid = ?", w.did, c); err != nil {
			return err
		}
	}
	return insertEvent(tx, w, seq)
}

// lean changes the same rows with one statement per table.
func lean(tx *sql.Tx, w *write, seq int64) error {
	if err := insertBlocks(tx, w); err != nil {
		return err
	}
	if err := insertRecord(tx, w); err != nil {
		return err
	}
	if err := updateHead(tx, w); err != nil {
		return err
	}
	if _, err := tx.Exec("UPDATE public_blob_indices SET rev = ? WHERE did = ?", w.rev, w.did); err != nil {
		return err
	}
	if len(w.dead) > 0 {
		args := []any{w.did}
		for _, c := range w.dead {
			args = append(args, c)
		}
		if _, err := tx.Exec("DELETE FROM blocks WHERE did = ? AND cid IN (?"+strings.Repeat(",?", len(w.dead)-1)+")", args...); err != nil {
			return err
		}
	}
	return insertEvent(tx, w, seq)
}

func insertBlocks(tx *sql.Tx, w *write) error {
	args := make([]any, 0, 4*len(w.cids))
	for i := range w.cids {
		args = append(args, w.did, w.cids[i], w.rev, w.vals[i])
	}
	_, err := tx.Exec("INSERT INTO blocks (did,cid,rev,value) VALUES (?,?,?,?)"+strings.Repeat(",(?,?,?,?)", len(w.cids)-1)+
		" ON CONFLICT (did,cid) DO UPDATE SET rev=excluded.rev,value=excluded.value", args...)
	return err
}

func insertRecord(tx *sql.Tx, w *write) error {
	_, err := tx.Exec("INSERT INTO records (did,created_at,nsid,rkey,cid,value) VALUES (?,?,?,?,?,?) ON CONFLICT (did,nsid,rkey) DO UPDATE SET created_at=excluded.created_at,cid=excluded.cid,value=excluded.value",
		w.did, w.rev, "app.bsky.feed.post", w.rkey, w.recCID, w.rec)
	return err
}

func updateHead(tx *sql.Tx, w *write) error {
	_, err := tx.Exec("UPDATE repos SET root = ?, rev = ? WHERE did = ?", w.cids[len(w.cids)-1], w.rev, w.did)
	return err
}

func insertEvent(tx *sql.Tx, w *write, seq int64) error {
	_, err := tx.Exec("INSERT INTO event_records (seq,created_at,did,type,data) VALUES (?,?,?,?,?)", seq, time.Now(), w.did, "commit", w.event)
	return err
}
