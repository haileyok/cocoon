package sqliteread

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// leftOut is the number of the page at 1 GB, which a database with pages of 4 KB leaves
// out. With another size it is an ordinary page.
const leftOut = 1<<30/4096 + 1

// cacheDB makes a database that ends in front of page leftOut, by before pages, without
// taking that much of the disk.
func cacheDB(path string, pageSize, before int) error {
	w, err := sql.Open("sqlite3", path)
	if err != nil {
		return err
	}
	for _, q := range []string{
		fmt.Sprintf("PRAGMA page_size=%d", pageSize),
		"CREATE TABLE t (k BLOB PRIMARY KEY, v BLOB) WITHOUT ROWID",
		"CREATE TABLE r (id INTEGER PRIMARY KEY, k BLOB)",
		"CREATE INDEX rk ON r (k)",
	} {
		if _, err := w.Exec(q); err != nil {
			return err
		}
	}
	if err := w.Close(); err != nil || before == 0 {
		return err
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	// Its size in pages is in the header.
	if _, err := f.WriteAt(binary.BigEndian.AppendUint32(nil, uint32(leftOut-before)), 28); err != nil {
		return err
	}
	return f.Truncate(int64(leftOut-before) * int64(pageSize))
}

// cacheModel writes at random, so that pages are split and joined all the time, and compares
// what the database has with what it should have.
func cacheModel(path string, pageSize, before, transactions int, seed uint64) error {
	if err := cacheDB(path, pageSize, before); err != nil {
		return err
	}
	r := rand.New(rand.NewPCG(seed, 1))
	open := func() (*sql.DB, error) {
		w, err := sql.Open("sqlite3", "file:"+path+"?_journal_mode=WAL&_synchronous=OFF&vfs="+WALWriter())
		if err != nil {
			return nil, err
		}
		w.SetMaxOpenConns(1)
		_, err = w.Exec(fmt.Sprintf("PRAGMA cache_size=%d", []int{20, 2000}[r.IntN(2)]))
		return w, err
	}
	w, err := open()
	if err != nil {
		return err
	}
	defer func() { w.Close() }()
	have := map[string]string{}
	compare := func(from *sql.DB, name string) error {
		for _, q := range []string{"SELECT k, v FROM t ORDER BY k", "SELECT r.k, v FROM r INDEXED BY rk CROSS JOIN t ON t.k = r.k ORDER BY r.k", "SELECT r.k, v FROM r NOT INDEXED CROSS JOIN t ON t.k = r.k"} {
			rows, err := from.Query(q)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			n := 0
			for rows.Next() {
				var k, v []byte
				if err := rows.Scan(&k, &v); err != nil {
					rows.Close()
					return err
				}
				if want, ok := have[string(k)]; !ok || want != string(v) {
					rows.Close()
					return fmt.Errorf("%s: %x has %.20x, want %.20x (%t)", name, k, v, want, ok)
				}
				n++
			}
			if err := rows.Err(); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			if n != len(have) {
				return fmt.Errorf("%s: %d of %d rows", name, n, len(have))
			}
		}
		return nil
	}
	ctx := context.Background()
	for i := range transactions {
		next := make(map[string]string, len(have))
		for k, v := range have {
			next[k] = v
		}
		tx, err := w.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		for range 1 + r.IntN(40) {
			if len(next) > 0 && r.IntN(4) == 0 {
				for k := range next { // any
					if _, err := tx.Exec("DELETE FROM t WHERE k = ?", []byte(k)); err != nil {
						return err
					}
					if _, err := tx.Exec("DELETE FROM r WHERE k = ?", []byte(k)); err != nil {
						return err
					}
					delete(next, k)
					break
				}
				continue
			}
			k := make([]byte, 8+r.IntN(40))
			for i := range k {
				k[i] = byte(r.Uint32())
			}
			v := bytes.Repeat([]byte{byte(r.Uint32())}, r.IntN(pageSize/6))
			if _, err := tx.Exec("INSERT INTO t VALUES (?, ?)", k, v); err != nil {
				return err
			}
			if _, err := tx.Exec("INSERT INTO r (id, k) VALUES (?, ?)", r.Int64(), k); err != nil {
				return err
			}
			next[string(k)] = string(v)
		}
		if r.IntN(5) == 0 {
			err = tx.Rollback()
		} else if err = tx.Commit(); err == nil {
			have = next
		}
		if err != nil {
			return err
		}
		if i%20 == 19 {
			if err := compare(w, "the same connection"); err != nil {
				return err
			}
		}
	}
	other, err := open()
	if err != nil {
		return err
	}
	defer other.Close()
	if err := compare(other, "another connection"); err != nil {
		return err
	}
	for _, table := range []string{"t", "r"} { // the whole one would name all pages that were never used
		var ok string
		if err := other.QueryRow("PRAGMA integrity_check(" + table + ")").Scan(&ok); err != nil || ok != "ok" {
			return fmt.Errorf("integrity_check: %s, %w", ok, err)
		}
	}
	var pages, size int
	if err := other.QueryRow("SELECT page_count, page_size FROM pragma_page_count, pragma_page_size").Scan(&pages, &size); err != nil {
		return err
	}
	if size != pageSize || before > 0 && pages <= leftOut {
		return fmt.Errorf("%d pages of %d bytes", pages, size)
	}
	return nil
}

// cacheCases are run in a process of their own each: a cache for pages of another size
// counts for all of it.
var cacheCases = map[string]func(dir string) error{
	// Two databases at a time, below 1 GB and across it.
	"4096": func(dir string) error {
		return atOnce(
			func() error { return cacheModel(filepath.Join(dir, "a"), 4096, 0, 400, 1) },
			func() error { return cacheModel(filepath.Join(dir, "b"), 4096, 300, 400, 2) },
			func() error { return cacheModel(filepath.Join(dir, "c"), 4096, 300, 400, 3) },
		)
	},
	"8192": func(dir string) error { return otherSize(dir, 8192) },
	"1024": func(dir string) error { return otherSize(dir, 1024) },
	// The other size comes while those with 4 KB are at work.
	"mixed": func(dir string) error {
		return atOnce(
			func() error { return cacheModel(filepath.Join(dir, "a"), 4096, 0, 600, 4) },
			func() error { return cacheModel(filepath.Join(dir, "b"), 4096, 300, 600, 5) },
			func() error { time.Sleep(50 * time.Millisecond); return otherSize(dir, 8192) },
			func() error { time.Sleep(50 * time.Millisecond); return otherSize(dir, 1024) },
		)
	},
	// So many swaps that they meet.
	"threads": func(string) error {
		do := make([]func() error, 8)
		for i := range do {
			do[i] = func() error {
				w, err := sql.Open("sqlite3", ":memory:")
				if err != nil {
					return err
				}
				defer w.Close()
				w.SetMaxOpenConns(1)
				if _, err := w.Exec("CREATE TABLE t (k BLOB PRIMARY KEY) WITHOUT ROWID"); err != nil {
					return err
				}
				const rows = 30000
				if _, err := w.Exec("WITH RECURSIVE n(k) AS (VALUES(1) UNION ALL SELECT k + 1 FROM n WHERE k < ?) INSERT INTO t SELECT CAST(randomblob(16) || zeroblob(700) AS BLOB) FROM n", rows); err != nil {
					return err
				}
				var ok string
				var n int
				if err := w.QueryRow("SELECT integrity_check, (SELECT count(*) FROM t) FROM pragma_integrity_check").Scan(&ok, &n); err != nil || ok != "ok" || n != rows {
					return fmt.Errorf("%s, %d rows, %w", ok, n, err)
				}
				return nil
			}
		}
		return atOnce(do...)
	},
	"own":   func(dir string) error { return commitTimes(dir, false) },
	"usual": func(dir string) error { return commitTimes(dir, true) },
}

func atOnce(do ...func() error) error {
	errs := make([]error, len(do))
	var wg sync.WaitGroup
	for i, f := range do {
		wg.Go(func() { errs[i] = f() })
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// otherSize fills several databases up to a little more than page leftOut: each has that
// page once, and it has to be one of those that are swapped.
func otherSize(dir string, size int) error {
	for i := range 12 {
		path := filepath.Join(dir, fmt.Sprint(size, "-", i))
		if err := cacheModel(path, size, 5+4*i, 100, uint64(i)); err != nil {
			return fmt.Errorf("round %d: %w", i, err)
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return nil
}

// commitTimes prints how long commits take that split pages, on a connection that holds
// 20,000 others: of 400 the one that takes longer than three quarters.
func commitTimes(dir string, usual bool) error {
	if usual {
		if err := cacheDB(filepath.Join(dir, "b"), 8192, 0); err != nil {
			return err
		}
	}
	path := filepath.Join(dir, "a")
	if err := cacheDB(path, 4096, 0); err != nil {
		return err
	}
	w, err := sql.Open("sqlite3", "file:"+path+"?_journal_mode=WAL&_synchronous=OFF")
	if err != nil {
		return err
	}
	defer w.Close()
	w.SetMaxOpenConns(1)
	for _, q := range []string{
		"PRAGMA cache_size=25000",
		"CREATE TABLE large (k INTEGER PRIMARY KEY, v)",
		"WITH RECURSIVE n(k) AS (VALUES(1) UNION ALL SELECT k + 1 FROM n WHERE k < 20000) INSERT INTO large SELECT k, zeroblob(4000) FROM n",
		"PRAGMA wal_checkpoint(TRUNCATE)",
	} {
		if _, err := w.Exec(q); err != nil {
			return err
		}
	}
	took := make([]time.Duration, 400)
	for i := range took {
		tx, err := w.Begin()
		if err != nil {
			return err
		}
		for range 3 {
			if _, err := tx.Exec("INSERT INTO t VALUES (randomblob(16), zeroblob(1500))"); err != nil {
				return err
			}
		}
		start := time.Now()
		if err := tx.Commit(); err != nil {
			return err
		}
		took[i] = time.Since(start)
	}
	slices.Sort(took)
	fmt.Println(took[300])
	return nil
}

// TestCache runs each case in a process of its own.
func TestCache(t *testing.T) {
	const env = "COCOON_TEST_CACHE"
	if name := os.Getenv(env); name != "" {
		if err := cacheCases[name](t.TempDir()); err != nil {
			t.Fatal(err)
		}
		return
	}
	if !CacheSet() {
		t.Fatal("SQLite doesn't use the cache")
	}
	run := func(t *testing.T, name string) string {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCache$")
		cmd.Env = append(os.Environ(), env+"="+name)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return string(out)
	}
	for _, name := range []string{"4096", "8192", "1024", "mixed", "threads"} {
		t.Run(name, func(t *testing.T) { run(t, name) })
	}
	t.Run("commits don't search it", func(t *testing.T) {
		commit := func(name string) time.Duration {
			line, _, _ := strings.Cut(run(t, name), "\n")
			d, err := time.ParseDuration(line)
			if err != nil {
				t.Fatal(err)
			}
			return d
		}
		own, usual := commit("own"), commit("usual")
		for try := 2; try < 4 || usual < own*3/2; try++ { // the machine may be busy
			if try == 8 {
				t.Fatalf("a commit takes %v, with the usual cache %v", own, usual)
			}
			own, usual = min(own, commit("own")), min(usual, commit("usual"))
		}
		t.Logf("a commit takes %v, with the usual cache %v", own, usual)
	})
}
