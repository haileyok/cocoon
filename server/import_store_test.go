package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/repomodel"
	"github.com/haileyok/cocoon/models"
	"gorm.io/gorm"
)

var usualBatchRows, usualPageRows = importBatchRows, importPageRows

// Small, so that the repos of the tests take several transactions and pages.
func init() { importBatchRows, importPageRows = 7, 5 }

// importBatches sets how much an import changes at a time, until t ends.
func importBatches(t *testing.T, rows, bytes, page int) {
	oldRows, oldBytes, oldPage := importBatchRows, importBatchBytes, importPageRows
	importBatchRows, importBatchBytes, importPageRows = rows, bytes, page
	t.Cleanup(func() { importBatchRows, importBatchBytes, importPageRows = oldRows, oldBytes, oldPage })
}

// importWorld is a world with one active account that has uploaded the blobs
// that the records of importCAR name.
func importWorld(t *testing.T, mdb *modelDB) (*world, *mAccount) {
	w := newWorld(t, mdb, 1)
	for i := range modelBlobs() {
		w.apply(mOp{Kind: "upload", A: i}, map[string]int{})
	}
	for i := range 6 {
		w.quiet("put", mWrite{Action: "put", Coll: i % 3, Key: i + 6, Val: i % 4, Blobs: []int{i % 3}})
	}
	return w, w.accts[0]
}

// repoReads are the public reads of a repo, each reduced to what depends on the
// records alone.
func repoReads(w *world, a *mAccount) map[string]func() (*reply, string) {
	reads := map[string]func() (*reply, string){
		"getRepo": func() (*reply, string) {
			got := w.get("com.atproto.sync.getRepo", "did", a.did)
			if got.code != 200 {
				return got, ""
			}
			car, err := repomodel.ParseCAR(got.body)
			if err != nil {
				return got, err.Error()
			}
			// Blocks of the old repo can be left if an import fails at its end.
			_, records, reachable, err := repomodel.LoadRepo(car.Map(), car.Roots[0], a.key)
			if err != nil {
				return got, err.Error()
			}
			return got, fmt.Sprint(len(reachable), records)
		},
		"checkAccountStatus": func() (*reply, string) {
			got := w.send(context.Background(), request{method: "GET", nsid: "com.atproto.server.checkAccountStatus", auth: "Bearer " + a.token})
			delete(got.json, "repoCommit")
			delete(got.json, "repoRev")
			delete(got.json, "repoBlocks")
			return got, fmt.Sprint(got.json)
		},
	}
	read := func(name, nsid string, query ...string) {
		reads[name] = func() (*reply, string) {
			got := w.get(nsid, query...)
			return got, string(got.body)
		}
	}
	for _, coll := range modelColls {
		read("listRecords "+coll, "com.atproto.repo.listRecords", "repo", a.did, "collection", coll, "limit", "100")
	}
	read("listBlobs", "com.atproto.sync.listBlobs", "did", a.did)
	reads["listMissingBlobs"] = func() (*reply, string) {
		got := w.send(context.Background(), request{method: "GET", nsid: "com.atproto.repo.listMissingBlobs", auth: "Bearer " + a.token})
		return got, string(got.body)
	}
	return reads
}

// TestReadersDuringImports: whoever reads a repo while it is imported sees the
// old one or the new one. Some imports fail at a random statement, and some of
// their clients leave.
func TestReadersDuringImports(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		defer fatalFailure(t)
		mdb, done := newSeqRunner(t, backend).open()
		defer done()
		w, a := importWorld(t, mdb)
		defer func() { w.stopEvts() }()
		reads := repoReads(w, a)

		var cars [2][]byte
		var recs [2]map[string]*mRecord
		states := map[string][]string{} // by read, the two answers
		for i := range cars {
			cars[i], recs[i] = w.importCAR(a, mOp{A: 1, Seed: uint64(i) + 11})
			if got := w.session(t.Context(), a, importRequest(cars[i])); got.code != 200 {
				t.Fatalf("import: %s", got)
			}
			w.imported(a, recs[i])
			w.checkAll()
			for name, read := range reads {
				got, state := read()
				if got.code != 200 {
					t.Fatalf("%s: %s", name, got)
				}
				states[name] = append(states[name], state)
			}
		}
		for name, state := range states {
			if state[0] == state[1] && name != "listMissingBlobs" { // none is missing
				t.Errorf("%s can't tell the repos apart: %s", name, state[0])
			}
		}

		stop := make(chan struct{})
		var wg sync.WaitGroup
		var faults atomic.Int64 // odd while one is armed
		var seen [2]atomic.Int64
		for name, read := range reads {
			wg.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
					}
					before := faults.Load()
					got, state := read()
					switch i := slices.Index(states[name], state); {
					case got.code != 200 && (before%2 == 1 || faults.Load() != before):
						// The failure can have hit the read.
					case got.code != 200 || i < 0:
						t.Errorf("%s during an import: %.300s\n%.1000s", name, got, state)
						return
					default:
						seen[i].Add(1)
					}
				}
			})
		}
		rnd := mrand.New(mrand.NewPCG(1, 2))
		now := 1
		for n := range 40 {
			ctx, cancel := context.WithCancel(t.Context())
			failing := n%2 == 1
			if failing {
				faults.Add(1)
				mdb.faults.arm(rnd.IntN(120), []faultMode{faultError, faultCancel}[rnd.IntN(2)], cancel)
			}
			got := w.session(ctx, a, importRequest(cars[1-now]))
			mdb.faults.disarm()
			cancel()
			if got.code == 200 {
				now = 1 - now
			} else if !failing {
				t.Errorf("import %d: %s", n, got)
			}
			for name, read := range reads {
				// A statement that failed is out of the way now, but not
				// one's client that left while it was running.
				if got, state := read(); got.code != 200 || state != states[name][now] {
					t.Errorf("%s after import %d: %.300s", name, n, got)
				}
			}
			if failing {
				faults.Add(1)
			}
			if t.Failed() {
				break
			}
		}
		close(stop)
		wg.Wait()
		if seen[0].Load() == 0 || seen[1].Load() == 0 {
			t.Errorf("the readers saw the repos %d and %d times", seen[0].Load(), seen[1].Load())
		}
		if n := len(w.s.repoGates.gates); n != 0 {
			t.Errorf("%d gates are kept", n)
		}
		w.must(w.s.settleImports(t.Context()), "settle imports")
		w.imported(a, recs[now])
		w.checkAll()
	})
}

// TestImportStopsWithTheServer stops an import before every statement, and then
// the return to the old repo at the next start as often as it takes statements.
func TestImportStopsWithTheServer(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		defer fatalFailure(t)
		mdb, done := newSeqRunner(t, backend).open()
		defer done()
		w, a := importWorld(t, mdb)
		defer func() { w.stopEvts() }()
		step := 1
		if backend == "postgres" && !soaking() {
			step = 7
		}
		undone, kept := 0, 0
		for at := 0; ; at += step {
			car, recs := w.importCAR(a, mOp{A: 1, Seed: uint64(at)%2 + 11})
			mdb.faults.arm(at, faultStop, w.s.imports.stop)
			got := w.session(t.Context(), a, importRequest(car))
			_, hit := mdb.faults.disarm()
			where := fmt.Sprintf("stopped at statement %d (%.90s)", at, hit)
			switch {
			case got.code == http.StatusOK:
				w.imported(a, recs)
				kept++
			case got.code == http.StatusServiceUnavailable && got.error() == "ServiceUnavailable":
				undone++
			default:
				t.Fatalf("%s: %s", where, got)
			}
			if hit == "" {
				break
			}
			for i := 0; ; i += 3 {
				ctx, cancel := context.WithCancel(t.Context())
				mdb.faults.arm(i, faultCancel, cancel)
				err := w.s.settleImports(ctx)
				_, hit := mdb.faults.disarm()
				cancel()
				if hit == "" {
					if err != nil {
						t.Fatalf("%s: going back: %v", where, err)
					}
					break
				}
			}
			w.restart()
			if n := len(w.s.repoGates.gates); n != 0 {
				t.Fatalf("%s: %d repos are closed after the next start", where, n)
			}
			w.must(w.s.settleImports(t.Context()), "settle imports")
			if n := countWhere(t, w.s, "unfinished_imports", "did = ?", a.did); n != 0 {
				t.Fatalf("%s: the import is still noted", where)
			}
			if msg := w.try(w.checkAll); msg != "" {
				t.Fatalf("%s, then answered %s, and after the next start: %s", where, got, msg)
			}
		}
		if undone == 0 || kept < 2 {
			t.Errorf("%d imports were undone, %d happened", undone, kept)
		}
	})
}

// TestImportAnswersWhatHappened: the connection to the database can break after a
// COMMIT took effect. An import succeeds or fails by what is stored then.
func TestImportAnswersWhatHappened(t *testing.T) {
	defer fatalFailure(t)
	mdb, done := newSeqRunner(t, "sqlite").open()
	defer done()
	w, a := importWorld(t, mdb)
	defer func() { w.stopEvts() }()
	failed, succeeded := 0, 0
	for at := 0; ; at++ {
		car, recs := w.importCAR(a, mOp{A: 1, Seed: uint64(at)%2 + 11})
		mdb.faults.arm(at, faultLostAck, nil)
		got := w.session(t.Context(), a, importRequest(car))
		_, hit := mdb.faults.disarm()
		if got.code == 200 {
			succeeded++
			w.imported(a, recs)
		} else {
			failed++
		}
		w.must(w.s.settleImports(t.Context()), "settle imports")
		if msg := w.try(w.checkAll); msg != "" {
			t.Fatalf("no answer to statement %d (%.90s), then answered %s: %s", at, hit, got, msg)
		}
		if hit == "" {
			break
		}
	}
	if failed == 0 || succeeded < 2 {
		t.Errorf("%d imports failed, %d succeeded", failed, succeeded)
	}
}

// Each of an import's many transactions writes every page that it changes, to the
// WAL and later to the database. Rows in the order of the index change few pages,
// and in random order about one for each row.
func TestImportWritesInIndexOrder(t *testing.T) {
	defer fatalFailure(t)
	mdb, done := newSeqRunner(t, "sqlite").open()
	defer done()
	w := newWorld(t, mdb, 1)
	a := w.accts[0]
	defer func() { w.stopEvts() }()
	car, recs := w.importCAR(a, mOp{A: 1, Seed: 11})
	parsed, err := repomodel.ParseCAR(car)
	w.must(err, "parse the CAR")
	slices.Reverse(parsed.Blocks) // importCAR sorts them
	car = repomodel.WriteCAR(parsed.Roots, parsed.Blocks)
	if got := w.session(t.Context(), a, importRequest(car)); got.code != 200 {
		t.Fatalf("import: %s", got)
	}
	w.imported(a, recs)
	w.checkAll()
	// A rowid tells when a row was added.
	for _, key := range []string{
		"hex(cid) FROM blocks WHERE cid <> (SELECT root FROM repos WHERE did = blocks.did) AND rev = (SELECT rev FROM repos WHERE did = blocks.did)",
		"nsid || '/' || rkey FROM records WHERE 1",
		"nsid || '/' || rkey || '/' || blob_cid FROM public_blob_refs WHERE 1",
	} {
		var keys []string
		if err := mdb.gdb.Raw("SELECT "+key+" AND did = ? ORDER BY rowid", a.did).Scan(&keys).Error; err != nil {
			t.Fatal(err)
		}
		if len(keys) < 5 || !slices.IsSorted(keys) {
			t.Errorf("%d rows, not in the order of their key: %.600s", len(keys), key+" "+strings.Join(keys, " "))
		}
	}
}

// An import writes faster than a slow disk takes it. When the WAL is over the limit
// for commits, one of them copies it, and every writer waits. That took 43 s on a
// simulated spinning disk, and creates of other accounts failed.
func TestImportWaitsForCheckpoints(t *testing.T) {
	for _, when := range []string{"adding", "deleting", "stuck"} {
		t.Run(when, func(t *testing.T) {
			defer fatalFailure(t)
			oldPages, oldWait := importWALPages, importCheckpointWait
			defer func() { importWALPages, importCheckpointWait = oldPages, oldWait }()
			if when == "stuck" {
				importCheckpointWait = 200 * time.Millisecond
			}
			mdb, done := newSeqRunner(t, "sqlite").open()
			defer done()
			pool := db.NewSQLitePool(mdb.pool) // as SQLiteDialector does
			mdb.gdb.ConnPool, mdb.gdb.Statement.ConnPool = pool, pool
			w, a := importWorld(t, mdb)
			defer func() { w.stopEvts() }()
			walPages := func() int64 {
				size, _, err := pool.WALSize(t.Context())
				w.must(err, "size of the WAL")
				return size / 4096
			}

			// A long read keeps the checkpoints from copying what comes after it.
			read, err := mdb.pool.Conn(t.Context())
			w.must(err, "connect")
			defer read.Close()
			for _, q := range []string{"BEGIN DEFERRED", "SELECT COUNT(*) FROM records"} {
				_, err := read.ExecContext(t.Context(), q)
				w.must(err, q)
			}
			// Not before the read, or a checkpoint of everything lets the WAL start over,
			// and it never gets as long as this expects.
			ctx, stop := context.WithCancel(t.Context())
			kept := make(chan error, 1)
			go func() { kept <- pool.KeepCheckpointed(ctx, 100) }()
			defer func() {
				stop()
				if err := <-kept; err != nil {
					t.Error(err)
				}
			}()
			car, recs := w.importCAR(a, mOp{A: 1, Seed: 11})
			answer := make(chan *reply, 1)
			importWALPages = int(walPages()) + 20 // the import writes about 80
			var deleted atomic.Int64
			if when == "deleting" {
				importWALPages = db.LongWALPages
				raw := w.s.db.Client().Callback().Raw()
				of := func(tx *gorm.DB) bool { return strings.HasPrefix(tx.Statement.SQL.String(), "DELETE FROM blocks") }
				w.must(raw.Before("gorm:raw").Register("test:long", func(tx *gorm.DB) {
					// For the second look alone: after it the WAL is too short to be copied.
					if importWALPages = db.LongWALPages; of(tx) && deleted.Load() < int64(importBatchRows) {
						importWALPages = 1
					}
				}), "make the WAL too long")
				w.must(raw.After("gorm:raw").Register("test:deleted", func(tx *gorm.DB) {
					if of(tx) {
						deleted.Add(tx.RowsAffected)
					}
				}), "count what is deleted")
			}
			go func() { answer <- w.session(t.Context(), a, importRequest(car)) }()
			var got *reply
			if when == "stuck" {
				got = <-answer // it doesn't wait forever
			} else {
				if when == "deleting" {
					eventually(t, "blocks are deleted", func() bool { return deleted.Load() > 0 })
				} else {
					eventually(t, "the WAL is as long as an import may make it", func() bool { return walPages() >= int64(importWALPages) })
				}
				select {
				case got = <-answer:
					t.Errorf("did not wait: %s", got)
				case <-time.After(500 * time.Millisecond):
				}
				if n := deleted.Load(); n > int64(importBatchRows) {
					t.Errorf("%d blocks were deleted without a look at the WAL, want at most %d", n, importBatchRows)
				}
				if n := walPages(); when == "adding" && n > int64(importWALPages)+30 {
					t.Errorf("the WAL has %d pages, want %d and one transaction's", n, importWALPages)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				_, err := pool.ExecContext(ctx, "UPDATE repos SET rev = rev WHERE did = ?", "did:example:other")
				w.must(err, "another write meanwhile")
			}
			_, err = read.ExecContext(t.Context(), "ROLLBACK")
			w.must(err, "end the read")
			if got == nil {
				got = <-answer
			}
			if got.code != 200 {
				t.Fatalf("import: %s", got)
			}
			w.imported(a, recs)
			w.checkAll()
		})
	}
}

// waitForImports returns once n imports of did hold or wait for its place.
func waitForImports(t *testing.T, s *Server, did string, n int) {
	t.Helper()
	eventually(t, fmt.Sprintf("%d imports of the account wait", n), func() bool {
		l := &s.imports.accounts
		l.mu.Lock()
		defer l.mu.Unlock()
		return l.held[did] != nil && l.held[did].users == n
	})
}

// A client that gives up on an import can't know that it goes on, and sends it
// again. It used to get a 409 then, although its repo had been imported.
func TestImportSentAgain(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		defer fatalFailure(t)
		mdb, done := newSeqRunner(t, backend).open()
		defer done()
		w, a := importWorld(t, mdb)
		defer func() { w.stopEvts() }()
		car, recs := w.importCAR(a, mOp{A: 1, Seed: 11})

		ctx, leave := context.WithCancel(t.Context())
		defer leave()
		again := make(chan *reply, 1)
		var left atomic.Bool
		mdb.faults.mu.Lock()
		mdb.faults.hook = func(query string) { // the first is at its third step
			if strings.HasPrefix(query, "SELECT nsid, rkey, cid, value FROM records") && left.CompareAndSwap(false, true) {
				leave()
				go func() { again <- w.session(t.Context(), a, importRequest(car)) }()
				waitForImports(t, w.s, a.did, 2)
			}
		}
		mdb.faults.mu.Unlock()
		if got := w.session(ctx, a, importRequest(car)); got.code != 200 {
			t.Errorf("the import whose client left: %s", got)
		}
		if got := <-again; got.code != 200 {
			t.Errorf("sent again: %s", got)
		}
		w.imported(a, recs)
		w.checkAll()
	})
}

// Of two imports at once the later one replaces the earlier, as in the reference.
func TestImportsAtOnce(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		defer fatalFailure(t)
		mdb, done := newSeqRunner(t, backend).open()
		defer done()
		w, a := importWorld(t, mdb)
		defer func() { w.stopEvts() }()

		release, err := w.s.imports.waitForTurn(t.Context())
		w.must(err, "take the turn")
		var answers [2]chan *reply
		var recs [2]map[string]*mRecord
		for i := range answers {
			var car []byte
			car, recs[i] = w.importCAR(a, mOp{A: 1, Seed: uint64(i) + 11})
			answers[i] = make(chan *reply, 1)
			go func() { answers[i] <- w.session(t.Context(), a, importRequest(car)) }()
			waitForImports(t, w.s, a.did, i+1)
		}
		release()
		for i := range answers {
			if got := <-answers[i]; got.code != 200 {
				t.Errorf("import %d: %s", i, got)
			}
			// Both make the uploads permanent that their records name.
			a.recs = recs[i]
			for c, b := range a.blobs {
				b.untethered = b.untethered && a.refCount(c) == 0
			}
		}
		w.imported(a, recs[1])
		w.checkAll()
	})
}

// A record written while an import's body arrives would be lost without a word.
// The reference loses it; here the import is refused.
func TestWriteWhileAnImportArrives(t *testing.T) {
	defer fatalFailure(t)
	mdb, done := newSeqRunner(t, "sqlite").open()
	defer done()
	w, a := importWorld(t, mdb)
	defer func() { w.stopEvts() }()
	car, _ := w.importCAR(a, mOp{A: 1, Seed: 11})

	arriving, send := io.Pipe()
	sent := sendImport(t, w.s, &testAccount{Did: a.did}, arriving)
	if _, err := send.Write(car[:10]); err != nil { // it is reading
		t.Fatal(err)
	}
	w.quiet("put", mWrite{Action: "put", Coll: 1, Key: 20, Val: 3, Blobs: []int{1}})
	if _, err := send.Write(car[10:]); err != nil {
		t.Fatal(err)
	}
	send.Close()
	sent.want(t, http.StatusConflict, `"InvalidSwap"`, "repository changed during import")
	w.checkAll()
}

// Reading all records in pages must not read all of them for each page, also when
// the database knows nothing about the table yet.
func TestRecordPagesFollowTheIndex(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		mdb := signupDBs(t, backend)()
		if err := mdb.gdb.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 5000)
			INSERT INTO records (did, created_at, nsid, rkey, cid, value) SELECT 'did:plc:x', '', 'a.b.c', 'key' || i, 'cid', ? FROM n`, []byte("x")).Error; err != nil {
			t.Fatal(err)
		}
		r := &repoRows{s: &Server{db: db.NewDB(mdb.gdb)}, ctx: t.Context(), did: "did:plc:x"}
		explain := map[string]string{"sqlite": "EXPLAIN QUERY PLAN ", "postgres": "EXPLAIN "}[backend]
		var plan []string
		if err := r.inKeyOrder(func(d *db.DB) error {
			var steps []struct {
				SQLite   string `gorm:"column:detail"`
				Postgres string `gorm:"column:QUERY PLAN"`
			}
			err := d.Raw(t.Context(), explain+recordsAfterSQL, nil, r.did, "a.b.c", "key2", 500).Scan(&steps).Error
			for _, step := range steps {
				plan = append(plan, step.SQLite+step.Postgres)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		got := strings.Join(plan, "\n")
		if want := map[string]string{"sqlite": "SEARCH records USING INDEX", "postgres": "Index Scan using records_pkey"}[backend]; !strings.Contains(got, want) {
			t.Errorf("plan:\n%s", got)
		}
		if strings.Contains(got, "Sort") || strings.Contains(got, "TEMP B-TREE") {
			t.Errorf("each page sorts all records:\n%s", got)
		}
	})
}

// TestImportThatCannotBeUndone: an import fails over a repo that had lost a
// block, so there is no way back. Nobody may read the mix or write to it.
// Importing again repairs it, and the account can still be taken down or
// deleted.
func TestImportThatCannotBeUndone(t *testing.T) {
	setUp := func(t *testing.T) (*world, *mAccount, mOp) {
		mdb, done := newSeqRunner(t, "sqlite").open()
		t.Cleanup(done)
		w, a := importWorld(t, mdb)
		t.Cleanup(func() { w.stopEvts() })
		ctx, op := t.Context(), mOp{A: 1, Seed: 11}
		blocks := countWhere(t, w.s, "blocks", "did = ?", a.did)
		for _, r := range a.recs {
			w.must(w.s.db.Exec(ctx, "DELETE FROM blocks WHERE did = ? AND cid = ?", nil, a.did, []byte(r.cid)).Error, "lose a block")
			break
		}
		w.must(w.s.db.Exec(ctx, "CREATE TRIGGER fail_import BEFORE UPDATE OF root ON repos BEGIN SELECT RAISE(ABORT, 'test failure'); END", nil).Error, "create trigger")
		car, _ := w.importCAR(a, op)
		if got := w.session(ctx, a, importRequest(car)); got.code != 500 {
			t.Fatalf("import: %s", got)
		}
		if n := countWhere(t, w.s, "blocks", "did = ?", a.did); n < blocks {
			t.Errorf("of %d blocks %d are left, though there is no way back", blocks, n)
		}
		w.must(w.s.db.Exec(ctx, "DROP TRIGGER fail_import", nil).Error, "drop trigger")
		return w, a, op
	}
	closed := func(t *testing.T, w *world, a *mAccount) {
		t.Helper()
		write, _ := w.writeRequest(a, mOp{Kind: "create", Writes: single("create", 1, 1)})
		upload := request{method: "POST", nsid: "com.atproto.repo.uploadBlob", body: []byte("new"), mime: modelMimes[0]}
		for name, got := range map[string]*reply{
			"createRecord": w.session(t.Context(), a, write),
			"uploadBlob":   w.session(t.Context(), a, upload),
			"getRepo":      w.get("com.atproto.sync.getRepo", "did", a.did),
			"listRecords":  w.get("com.atproto.repo.listRecords", "repo", a.did, "collection", likeColl),
		} {
			if got.code != 503 || got.error() != "RepoUnavailable" {
				t.Errorf("%s: %s", name, got)
			}
		}
		// With one, deleting a record in a space could free a blob that the
		// old repo has.
		if n := countWhere(t, w.s, "public_blob_indices", "did = ?", a.did); n != 0 {
			t.Error("the references to blobs count as complete")
		}
	}

	t.Run("import again", func(t *testing.T) {
		defer fatalFailure(t)
		w, a, op := setUp(t)
		closed(t, w, a)
		w.restart()
		closed(t, w, a)
		w.must(w.s.settleImports(t.Context()), "settle imports")
		closed(t, w, a)
		w.importRepo(a, op, map[string]int{})
		w.checkAll()
		w.setActive(a, true)
		w.quiet("put", single("put", 1, 2, 1)...)
		w.checkAll()
	})
	t.Run("take down", func(t *testing.T) {
		defer fatalFailure(t)
		w, a, _ := setUp(t)
		for _, applied := range []bool{true, false} {
			if got := w.admin(a.did, map[string]any{"takedown": map[string]any{"applied": applied}}); got.code != 200 {
				t.Errorf("takedown %v: %s", applied, got)
			}
		}
		if got := w.get("com.atproto.sync.getRepo", "did", a.did); got.code != 503 {
			t.Errorf("getRepo: %s", got)
		}
	})
	t.Run("delete", func(t *testing.T) {
		defer fatalFailure(t)
		w, a, _ := setUp(t)
		w.addAccount("")
		w.quiet("delete-account")
		w.checkAll()
		for _, table := range []string{"records", "blocks", "public_blob_refs", "public_blob_indices", "unfinished_imports"} {
			if n := countWhere(t, w.s, table, "did = ?", a.did); n != 0 {
				t.Errorf("%d %s are left", n, table)
			}
		}
		if n := len(w.s.repoGates.gates); n != 0 {
			t.Errorf("%d gates are kept", n)
		}
	})
}

// TestImportTransactionsAreSmall: on SQLite every other write on the server
// waits for an import's transaction. It was one for all, which took seconds for
// a large repo, and past the busy timeout of 10 s the others failed.
func TestImportTransactionsAreSmall(t *testing.T) {
	defer fatalFailure(t)
	importBatches(t, 100, 64<<10, 100)
	mdb, done := newSeqRunner(t, "sqlite").open()
	defer done()
	w := newWorld(t, mdb, 1)
	defer func() { w.stopEvts() }()
	a := w.accts[0]
	rec := recordSQL(t, mdb.gdb, sqliteDSN(mdb.path, false))

	// Many small records, few large ones, and references to blobs.
	image := func(i int) map[string]any {
		return map[string]any{"$type": "blob", "ref": repomodel.SumRawCID([]byte(fmt.Sprint("image", i))), "mimeType": "image/png", "size": int64(5)}
	}
	for round := range 2 {
		cids, data := map[string]repomodel.CID{}, repomodel.Blocks{}
		recs := map[string]*mRecord{}
		add := func(path string, value map[string]any) {
			r := newMRecord(value)
			recs[path], cids[path], data[r.cid] = r, r.cid, r.cbor
		}
		for i := range 1000 {
			add(fmt.Sprintf("app.bsky.feed.like/k%d%05d", round, i), map[string]any{"$type": "app.bsky.feed.like", "n": int64(i + round)})
		}
		for i := range 20 {
			images := make([]any, 60)
			for j := range images {
				images[j] = image(round*10_000 + i*100 + j)
			}
			add(fmt.Sprintf("com.example.thing/large%d%d", round, i), map[string]any{"$type": "com.example.thing", "text": strings.Repeat("x", 20_000), "images": images, "n": int64(i)})
		}
		root, nodes := repomodel.BuildTree(cids)
		maps.Copy(data, nodes)
		head, commit, err := repomodel.SignCommit(a.did, nextRev(a.rev), root, a.priv)
		w.must(err, "sign")
		blocks := []repomodel.Block{{CID: head, Data: commit}}
		for _, c := range slices.Sorted(maps.Keys(data)) {
			blocks = append(blocks, repomodel.Block{CID: c, Data: data[c]})
		}
		rec.take()
		if got := w.session(t.Context(), a, importRequest(repomodel.WriteCAR([]repomodel.CID{head}, blocks))); got.code != 200 {
			t.Fatalf("import: %s", got)
		}
		stmts := rec.take()

		type size struct{ rows, bytes int64 }
		txs, loose := map[int64]*size{}, int64(0)
		for _, s := range stmts {
			if !s.isWrite() {
				continue
			}
			if s.Tx == 0 {
				loose++ // a transaction of its own
				txs[-loose] = &size{s.Rows, s.ArgBytes}
				continue
			}
			tx := txs[s.Tx]
			if tx == nil {
				tx = &size{}
				txs[s.Tx] = tx
			}
			tx.rows += s.Rows
			tx.bytes += s.ArgBytes
		}
		for _, tx := range txs {
			// One more row may be large.
			if tx.rows > int64(importBatchRows) || tx.bytes > int64(importBatchBytes)+25_000 {
				t.Errorf("a transaction changed %d rows with %d bytes", tx.rows, tx.bytes)
			}
		}
		// 3,600 rows at most are added and as many removed, 100 at a time.
		if len(txs) > 100 || len(stmts) > 1600 {
			t.Errorf("an import of %d records took %d transactions and %d statements", len(recs), len(txs), len(stmts))
		}
		w.imported(a, recs)
	}
	var refs []models.PublicBlobRef
	w.must(mdb.gdb.Find(&refs, "did = ?", a.did).Error, "read references")
	if len(refs) != 1200 {
		t.Errorf("%d references to blobs, want 1200", len(refs))
	}
	if got := w.get("com.atproto.sync.getRepo", "did", a.did); got.code != 200 {
		t.Errorf("getRepo: %s", got)
	}
}

// TestReadersWaitWithoutAConnection: the readers of a repo that is being
// imported could take all the connections that the import, or others, need.
func TestReadersWaitWithoutAConnection(t *testing.T) {
	defer fatalFailure(t)
	mdb, done := newSeqRunner(t, "sqlite").open()
	defer done()
	w, a := importWorld(t, mdb)
	defer func() { w.stopEvts() }()
	w.s.repoGates.shut(a.did)
	var wg sync.WaitGroup
	for range 5 {
		for _, read := range repoReads(w, a) {
			wg.Go(func() {
				if got, _ := read(); got.code != 200 {
					t.Errorf("after the import: %s", got)
				}
			})
		}
	}
	waiting := func() int {
		w.s.repoGates.mu.Lock()
		defer w.s.repoGates.mu.Unlock()
		return w.s.repoGates.gates[a.did].users - 1
	}
	for deadline := time.Now().Add(10 * time.Second); waiting() < 5*len(repoReads(w, a)) && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if n, inUse := waiting(), mdb.pool.Stats().InUse; n != 5*len(repoReads(w, a)) || inUse != 0 {
		t.Errorf("%d readers wait, with %d connections", n, inUse)
	}
	if got := w.get("com.atproto.sync.getLatestCommit", "did", a.did); got.code != 200 {
		t.Errorf("getLatestCommit: %s", got)
	}
	w.s.repoGates.settle(a.did, nil)
	wg.Wait()
}

// TestImportRepairsTheRepo: an import keeps what the old repo has too, but only
// if it is right.
func TestImportRepairsTheRepo(t *testing.T) {
	defer fatalFailure(t)
	mdb, done := newSeqRunner(t, "sqlite").open()
	defer done()
	w, a := importWorld(t, mdb)
	defer func() { w.stopEvts() }()
	op := mOp{A: 3, Seed: 11} // with the records it has
	car, _ := w.importCAR(a, op)
	for _, damage := range []string{"UPDATE blocks SET value = x'a0' WHERE did = ?", "UPDATE records SET value = x'a0' WHERE did = ?"} {
		w.must(w.s.db.Exec(t.Context(), damage, nil, a.did).Error, damage)
	}
	if got := w.session(t.Context(), a, importRequest(car)); got.code != 200 {
		t.Fatalf("import: %s", got)
	}
	_, recs := w.importCAR(a, op)
	w.imported(a, recs)
	w.checkAll()
}

// TestGetRepoSinceAfterAnImport: blocks that the old repo had too keep their
// revs, but whoever asks for what is new since an older rev still gets them all,
// also if the import comes between the two things that getRepo reads.
func TestGetRepoSinceAfterAnImport(t *testing.T) {
	defer fatalFailure(t)
	mdb, done := newSeqRunner(t, "sqlite").open()
	defer done()
	w, a := importWorld(t, mdb)
	defer func() { w.stopEvts() }()
	since := a.rev
	car, recs := w.importCAR(a, mOp{A: 3, Seed: 11}) // with the records it has
	var earlier string
	w.must(mdb.gdb.Raw("SELECT MAX(rev) FROM blocks WHERE did = ? AND rev < ?", a.did, since).Scan(&earlier).Error, "find an earlier rev")
	var once sync.Once
	mdb.faults.mu.Lock()
	mdb.faults.hook = func(query string) {
		if strings.Contains(query, "value FROM blocks") && strings.Contains(query, "ORDER BY rev DESC") { // getRepo's
			once.Do(func() {
				if got := w.session(t.Context(), a, importRequest(car)); got.code != 200 {
					t.Errorf("import: %s", got)
				}
			})
		}
	}
	mdb.faults.mu.Unlock()
	during := w.get("com.atproto.sync.getRepo", "did", a.did, "since", earlier)
	w.imported(a, recs)
	if n := countWhere(t, w.s, "blocks", "did = ? AND rev <= ?", a.did, since); n == 0 {
		t.Error("no block kept its rev")
	}
	all, after := w.get("com.atproto.sync.getRepo", "did", a.did), w.get("com.atproto.sync.getRepo", "did", a.did, "since", since)
	if all.code != 200 || string(all.body) != string(during.body) || string(all.body) != string(after.body) {
		t.Errorf("getRepo sends %d bytes, %d since %s, and %d since %s during the import", len(all.body), len(after.body), since, len(during.body), earlier)
	}
}

// TestServeAfterAShutdownDuringAnImport: the server doesn't wait for an import
// to end. The next start opens the repo only once it is the old one again, and
// doesn't index it before.
func TestServeAfterAShutdownDuringAnImport(t *testing.T) {
	defer fatalFailure(t)
	mdb, done := newSeqRunner(t, "sqlite").open()
	defer done()
	w, a := importWorld(t, mdb)
	getRepo := repoReads(w, a)["getRepo"]
	_, before := getRepo()
	w.drain()
	w.stopEvts()

	serve := func(listening func()) (stop func(), stopped chan error) {
		w.build()
		s := w.s
		s.httpd = &http.Server{Addr: reserveTCPAddr(t), Handler: s.echo}
		s.listen = func(ctx context.Context, addr string) (net.Listener, error) {
			listening()
			return serveListener(ctx, addr)
		}
		ctx, cancel := context.WithCancel(context.Background())
		stopped = make(chan error, 1)
		go func() { stopped <- s.Serve(ctx) }()
		waitForStatus(t, "http://"+s.httpd.Addr+"/xrpc/_health", nil)
		return cancel, stopped
	}

	stop, stopped := serve(func() {})
	var once sync.Once
	var stoppedAt time.Time
	mdb.faults.mu.Lock()
	mdb.faults.hook = func(query string) {
		if strings.HasPrefix(query, "INSERT INTO `records`") {
			once.Do(func() {
				stoppedAt = time.Now()
				stop()
				for isStopped := false; !isStopped && time.Since(stoppedAt) < 5*time.Second; time.Sleep(time.Millisecond) {
					w.s.imports.mu.Lock()
					isStopped = w.s.imports.stopped
					w.s.imports.mu.Unlock()
				}
			})
		}
	}
	mdb.faults.mu.Unlock()
	car, _ := w.importCAR(a, mOp{A: 1, Seed: 11})
	if got := w.session(t.Context(), a, importRequest(car)); got.code != http.StatusServiceUnavailable || got.error() != "ServiceUnavailable" {
		t.Errorf("the import answered %s", got)
	}
	if err := <-stopped; err != nil {
		t.Errorf("Serve: %v", err)
	}
	if took := time.Since(stoppedAt); took > 3*time.Second {
		t.Errorf("it took %v to stop", took)
	}

	listened := false
	stop, stopped = serve(func() {
		listened = true
		if got, _ := getRepo(); got.code != http.StatusServiceUnavailable || got.error() != "RepoUnavailable" {
			t.Errorf("getRepo in the middle of an import: %s", got)
		}
		if n := countWhere(t, w.s, "public_blob_indices", "did = ?", a.did); n != 0 {
			t.Error("the start indexed half an import")
		}
	})
	for deadline := time.Now().Add(10 * time.Second); w.s.repoGates.isShut(a.did) && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	if got, after := getRepo(); !listened || after != before {
		t.Errorf("after the next start getRepo answers %.200s", got)
	}
	stop()
	if err := <-stopped; err != nil {
		t.Errorf("Serve: %v", err)
	}
	w.start()
	defer func() { w.stopEvts() }()
	w.checkAll()
}

// An import over blocks that are there compares them with its own. It reads them
// before each transaction: on a slow disk the longest one would keep other writers
// waiting until they give up.
func TestImportReadsBeforeItsTransactions(t *testing.T) {
	eachBackend(t, func(t *testing.T, database string) {
		defer fatalFailure(t)
		mdb, done := newSeqRunner(t, database).open()
		defer done()
		w, a := importWorld(t, mdb)
		defer func() { w.stopEvts() }()
		car, recs := w.importCAR(a, mOp{A: 3, Seed: 11}) // with all that the account has
		sqlite := mdb.gdb.Name() == "sqlite"
		var stored []models.Block
		w.must(mdb.gdb.Find(&stored, "did = ?", a.did).Error, "read the blocks")
		there := map[string]bool{}
		for _, b := range stored {
			there[string(b.Cid)] = true
		}

		compares := map[string]bool{}
		for _, q := range comparedQueries {
			compares[q.SQL()] = true
		}
		var mu sync.Mutex
		ahead, compared := map[string]bool{}, 0
		cb := watched(w.s.db.Client()).Callback()
		w.must(cb.Row().Before("gorm:row").Register("test:ahead", func(tx *gorm.DB) {
			sql := sqlNumbered.ReplaceAllString(tx.Statement.SQL.String(), "?") // PostgreSQL's $1
			if !compares[sql] {
				return
			}
			if _, inside := tx.Statement.ConnPool.(gorm.TxCommitter); inside {
				t.Errorf("read inside a transaction: %.80s", sql)
			}
			mu.Lock()
			defer mu.Unlock()
			for _, v := range tx.Statement.Vars {
				if cid, ok := v.([]byte); ok {
					ahead[string(cid)] = true
				}
			}
		}), "watch the reads")
		w.must(cb.Create().Before("gorm:create").Register("test:ahead", func(tx *gorm.DB) {
			rows, _ := tx.Statement.Dest.([]models.Block)
			mu.Lock()
			defer mu.Unlock()
			for _, b := range rows {
				if there[string(b.Cid)] {
					if compared == 0 {
						// Whatever was read ahead, what counts is what is there now.
						res := tx.Session(&gorm.Session{NewDB: true}).Exec("UPDATE blocks SET value = ? WHERE did = ? AND cid = ?", []byte("other"), a.did, b.Cid)
						if res.Error != nil || res.RowsAffected != 1 {
							t.Errorf("change a block: %d rows, %v", res.RowsAffected, res.Error)
						}
					}
					if compared++; ahead[string(b.Cid)] != sqlite {
						t.Errorf("block %x, which is there: read before it is compared: %t", b.Cid, !sqlite)
					}
				}
			}
		}), "watch the blocks")
		if got := w.session(t.Context(), a, importRequest(car)); got.code != 200 {
			t.Fatalf("import: %s", got)
		}
		if compared < 5 {
			t.Errorf("only %d blocks were compared", compared)
		}
		w.imported(a, recs)
		w.checkAll()
		var other int64
		w.must(mdb.gdb.Model(&models.Block{}).Where("did = ? AND value = ?", a.did, []byte("other")).Count(&other).Error, "count changed blocks")
		if other != 0 {
			t.Error("a block that changed after it was read ahead was left so")
		}
	})
}

// What an import deletes of the repo before it can take long on a slow disk, so it
// follows from how long that takes how much is in one transaction.
func TestImportDeletesInShortSteps(t *testing.T) {
	defer fatalFailure(t)
	importBatches(t, 100, 1<<20, 100)
	mdb, done := newSeqRunner(t, "sqlite").open()
	defer done()
	w, a := importWorld(t, mdb)
	defer func() { w.stopEvts() }()
	const each = 5 * time.Millisecond
	rec := recordSQL(t, mdb.gdb, sqliteDSN(mdb.path, false))
	w.must(w.s.db.Client().Callback().Raw().Before("gorm:raw").Register("test:slow", func(tx *gorm.DB) {
		if strings.HasPrefix(tx.Statement.SQL.String(), "DELETE FROM blocks") {
			time.Sleep(each * time.Duration(len(tx.Statement.Vars)-1))
		}
	}), "slow down deletions")
	car, recs := w.importCAR(a, mOp{A: 1, Seed: 11})
	if got := w.session(t.Context(), a, importRequest(car)); got.code != 200 {
		t.Fatalf("import: %s", got)
	}
	deleted, all := map[int64]int64{}, int64(0)
	for _, s := range rec.take() {
		if strings.HasPrefix(s.Norm, "DELETE FROM blocks") {
			deleted[s.Tx] += s.Rows
			all += s.Rows
		}
	}
	for _, n := range deleted {
		if n > int64(deleteStepTime/each) {
			t.Errorf("one transaction deleted %d of %d blocks, which took %v", n, all, each*time.Duration(n))
		}
	}
	if all < 8 {
		t.Errorf("only %d blocks were deleted", all)
	}
	w.imported(a, recs)
	w.checkAll()
}

// importSteps is an account that imports a repo which has nothing of its own. Between
// two of the steps that delete the old repo's blocks, meanwhile is called.
func importSteps(t *testing.T, mdb *modelDB, meanwhile func(w *world, a *mAccount, old []byte)) (w *world, a *mAccount, recs map[string]*mRecord) {
	w, a = importWorld(t, mdb)
	old := w.get("com.atproto.sync.getRepo", "did", a.did).body
	car, recs := w.importCAR(a, mOp{A: 1, Seed: 11})
	deletes := 0
	mdb.faults.mu.Lock()
	mdb.faults.hook = func(query string) {
		if strings.HasPrefix(query, "DELETE FROM blocks") {
			if deletes++; deletes == 2 {
				meanwhile(w, a, old)
			}
		}
	}
	mdb.faults.mu.Unlock()
	if got := w.session(t.Context(), a, importRequest(car)); got.code != 200 {
		t.Fatalf("import: %s", got)
	}
	mdb.faults.mu.Lock()
	mdb.faults.hook = nil
	mdb.faults.mu.Unlock()
	if deletes < 3 && countWhere(t, w.s, "unfinished_imports", "did = ?", a.did) == 0 {
		t.Fatalf("the old blocks were deleted with %d statements", deletes)
	}
	return w, a, recs
}

// oldestWrite is importWorld's first write again. Its record's block is the last one
// that an import deletes.
func oldestWrite(w *world, a *mAccount) (request, resolvedWrite) {
	req, ws := w.writeRequest(a, mOp{Kind: "put", Writes: []mWrite{{Action: "put", Coll: 0, Key: 6, Val: 0, Blobs: []int{0}}}})
	return req, ws[0]
}

// onlyRepo checks that the blocks of a CAR are those of a complete repo with recs, and
// no others.
func onlyRepo(t *testing.T, a *mAccount, body []byte, recs map[string]*mRecord) {
	t.Helper()
	car, err := repomodel.ParseCAR(body)
	if err != nil {
		t.Errorf("not a CAR: %v", err)
		return
	}
	_, records, reachable, err := repomodel.LoadRepo(car.Map(), car.Roots[0], a.key)
	if err != nil {
		t.Errorf("the repo isn't complete: %v", err)
		return
	}
	if len(car.Blocks) != len(reachable) {
		t.Errorf("%d blocks, of which the repo has %d", len(car.Blocks), len(reachable))
	}
	if want := (&mAccount{recs: recs}).cids(); !maps.Equal(records, want) {
		t.Errorf("the records are %v, want %v", records, want)
	}
}

// What is written between two steps can have blocks that the next ones delete. So it
// waits for the last one.
//
// For a record that is the account's write lock alone, and without it this fails. A
// second import has three locks to wait for: that one, imports.accounts and
// imports.turn. Each is enough, so that half only fails without all of them.
func TestWritesBetweenTheStepsOfAnImport(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		for _, what := range []string{"a record", "the old repo"} {
			t.Run(what, func(t *testing.T) {
				defer fatalFailure(t)
				mdb, done := newSeqRunner(t, backend).open()
				defer done()
				answer := make(chan *reply, 1)
				var write resolvedWrite
				var old map[string]*mRecord
				w, a, recs := importSteps(t, mdb, func(w *world, a *mAccount, car []byte) {
					var req request
					req, write = oldestWrite(w, a)
					if old = a.recs; what == "the old repo" {
						req = importRequest(car)
					}
					go func() { answer <- w.session(t.Context(), a, req) }()
					select {
					case got := <-answer:
						t.Errorf("it didn't wait for the import: %s", got)
						answer <- got
					case <-time.After(100 * time.Millisecond):
					}
				})
				defer func() { w.stopEvts() }()
				if got := <-answer; got.code != 200 {
					t.Fatalf("%s: %s", what, got)
				}
				if what == "the old repo" {
					recs = old
				} else {
					recs[write.path()] = write.rec
				}
				onlyRepo(t, a, w.get("com.atproto.sync.getRepo", "did", a.did).body, recs)
			})
		}
	})
}

// If the server is killed between two steps, the account has the new repo and some
// blocks of the old one. The next start removes them, and gives them to nobody before.
// What the owner writes until then can need some of them again.
func TestStartAfterAKillBetweenTheStepsOfAnImport(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		defer fatalFailure(t)
		mdb, done := newSeqRunner(t, backend).open()
		defer done()
		before := ""
		var oldest request
		var write resolvedWrite
		w, a, recs := importSteps(t, mdb, func(w *world, a *mAccount, _ []byte) {
			before = a.rev
			oldest, write = oldestWrite(w, a)
			w.s.imports.stop() // what is not committed by now never is
		})
		defer func() { w.stopEvts() }()
		note := func() int64 { return countWhere(t, w.s, "unfinished_imports", "did = ? AND switched", a.did) }
		if n := note(); n != 1 {
			t.Fatalf("%d notes that blocks are left", n)
		}
		var left [][]byte // the old repo's blocks, oldest first
		w.must(mdb.gdb.Raw("SELECT cid FROM blocks WHERE did = ? AND rev <= ? ORDER BY rev", a.did, before).Scan(&left).Error, "list the blocks that are left")
		returns := write.rec.cid
		var old *repomodel.CID // one that nobody needs again
		found := false
		for _, raw := range left {
			c, err := repomodel.CIDFromBytes(raw)
			w.must(err, "parse a CID")
			if c == returns {
				found = true
			} else {
				old = &c
			}
		}
		if old == nil || !found {
			t.Fatalf("%d blocks are left, not the ones for this test", len(left))
		}

		w.stopEvts()
		w.build()
		w.must(w.s.closeUnfinishedImports(t.Context()), "close unfinished imports")
		w.must(w.s.migratePublicBlobIndexes(t.Context()), "migrate public blob indexes")
		answers := map[string]chan *reply{}
		for name, read := range map[string][]string{
			"getRepo":       {"com.atproto.sync.getRepo", "did", a.did},
			"getRepo since": {"com.atproto.sync.getRepo", "did", a.did, "since", before},
			"getBlocks":     {"com.atproto.sync.getBlocks", "did", a.did, "cids", old.String()},
		} {
			answer := make(chan *reply, 1)
			answers[name] = answer
			go func() { answer <- w.get(read[0], read[1:]...) }()
		}
		// A client that hangs up isn't waited for, and nothing else ends its wait.
		ctx, hangUp := context.WithCancel(t.Context())
		left100ms := time.AfterFunc(100*time.Millisecond, hangUp)
		start := time.Now()
		w.send(ctx, request{method: "GET", nsid: "com.atproto.sync.getRepo", query: url.Values{"did": {a.did}}})
		if left100ms.Stop() || time.Since(start) > 5*time.Second {
			t.Errorf("a client that hung up after 100 ms got its answer after %v", time.Since(start))
		}
		for name, answer := range answers {
			if len(answer) > 0 {
				got := <-answer
				t.Errorf("%s answered while old blocks were left: %d, %d bytes", name, got.code, len(got.body))
				answers[name] = nil
			}
		}
		if got := w.get("com.atproto.repo.listRecords", "repo", a.did, "collection", write.coll); got.code != 200 {
			t.Errorf("listRecords before the rest is removed: %s", got) // it sends no blocks, and doesn't wait
		}
		if got := w.session(t.Context(), a, oldest); got.code != 200 {
			t.Errorf("a write before the rest is removed: %s", got)
		}
		w.must(w.s.settleImports(t.Context()), "settle imports")
		recs[write.path()] = write.rec
		for name, answer := range answers {
			if answer == nil {
				continue
			}
			var got *reply
			select {
			case got = <-answer:
			case <-time.After(10 * time.Second):
				t.Fatalf("%s still waits", name)
			}
			if name != "getBlocks" {
				onlyRepo(t, a, got.body, recs)
			} else if got.code != 400 || got.error() != "InvalidRequest" {
				t.Errorf("getBlocks of an old block: %s", got)
			}
		}
		onlyRepo(t, a, w.get("com.atproto.sync.getRepo", "did", a.did).body, recs)
		if n := note(); n != 0 {
			t.Error("the note is still there")
		}
		if n := len(w.s.repoGates.gates) + len(w.s.oldBlocks.gates); n != 0 {
			t.Errorf("%d gates are kept", n)
		}
	})
}

// If the old blocks can't be removed, the account can be read all the same: too many
// blocks do less harm than none. Each try says so in the log.
func TestImportWhoseRestCannotBeRemoved(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		defer fatalFailure(t)
		mdb, done := newSeqRunner(t, backend).open()
		defer done()
		w, a := importWorld(t, mdb)
		defer func() { w.stopEvts() }()
		full := true
		fail := func() {
			w.must(w.s.db.Client().Callback().Raw().Before("gorm:raw").Replace("test:full", func(tx *gorm.DB) {
				if full && strings.HasPrefix(tx.Statement.SQL.String(), "DELETE FROM blocks") {
					_ = tx.AddError(errors.New("the disk is full"))
				}
			}), "let deletions fail")
		}
		fail()
		car, recs := w.importCAR(a, mOp{A: 1, Seed: 11})
		if got := w.session(t.Context(), a, importRequest(car)); got.code != 200 {
			t.Fatalf("import: %s", got)
		}
		check := func(when string, failures int) {
			t.Helper()
			said := 0
			for _, line := range w.log.lines {
				if strings.Contains(line, "level=ERROR") && strings.Contains(line, "the disk is full") && strings.Contains(line, "will try again") && strings.Contains(line, a.did) {
					said++
				}
			}
			if said != failures {
				t.Errorf("%s: %d errors in the log, want %d", when, said, failures)
			}
			got := w.get("com.atproto.sync.getRepo", "did", a.did)
			c, err := repomodel.ParseCAR(got.body)
			if err != nil {
				t.Fatalf("%s: getRepo: %d, %v", when, got.code, err)
			}
			if _, records, _, err := repomodel.LoadRepo(c.Map(), c.Roots[0], a.key); err != nil || !maps.Equal(records, (&mAccount{recs: recs}).cids()) {
				t.Errorf("%s: getRepo sends %v, %v", when, records, err)
			}
		}
		check("after the import", 1)
		w.must(w.s.settleImports(t.Context()), "settle imports")
		check("after the next try", 2)
		w.stopEvts()
		w.build()
		fail()
		w.must(w.s.closeUnfinishedImports(t.Context()), "close unfinished imports")
		w.must(w.s.settleImports(t.Context()), "settle imports")
		check("after the next start", 3)
		full = false
		w.must(w.s.settleImports(t.Context()), "settle imports")
		check("once there is room", 3)
		onlyRepo(t, a, w.get("com.atproto.sync.getRepo", "did", a.did).body, recs)
	})
}
