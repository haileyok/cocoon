package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"gorm.io/gorm"
)

func openFilePool(t *testing.T) *SQLitePool {
	t.Helper()
	p, err := OpenSQLitePool("sqlite3", filepath.Join(t.TempDir(), "a.db")+fileOptions)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	if _, err := p.ExecContext(t.Context(), "CREATE TABLE n (id INTEGER PRIMARY KEY, v INTEGER)"); err != nil {
		t.Fatal(err)
	}
	return p
}

// markConn marks the connection that q runs on. A temporary table belongs to one
// connection.
func markConn(t *testing.T, q execer) {
	t.Helper()
	if _, err := q.ExecContext(t.Context(), "CREATE TEMP TABLE mark (x)"); err != nil {
		t.Fatal(err)
	}
}

func hasMark(t *testing.T, tx gorm.ConnPool) bool {
	t.Helper()
	var n int
	if err := tx.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM temp.sqlite_schema WHERE name = 'mark'").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n == 1
}

// All writers use one connection, one after the other, and reads have others.
func TestWritersShareConnection(t *testing.T) {
	p := openFilePool(t)
	markConn(t, p)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 20 {
				tx, err := p.BeginTx(t.Context(), nil)
				if err != nil {
					t.Error(err)
					return
				}
				if !hasMark(t, tx) {
					t.Error("a transaction has another connection")
				}
				if _, err := tx.ExecContext(t.Context(), "INSERT INTO n (v) VALUES (1)"); err != nil {
					t.Error(err)
				}
				if err := tx.(gorm.TxCommitter).Commit(); err != nil {
					t.Error(err)
				}
				if hasMark(t, p) {
					t.Error("a read has the writers' connection")
				}
			}
		})
	}
	wg.Wait()
	if open := p.writes.Stats().OpenConnections; open != 1 {
		t.Errorf("%d connections for writers", open)
	}
	var n int
	if err := p.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM n").Scan(&n); err != nil || n != 160 {
		t.Errorf("%d rows: %v", n, err)
	}
}

// database/sql rolls a transaction back when its context ends, and closes the
// connection. The next writer gets a new one, with the same settings, and doesn't find
// the old transaction still open.
func TestWriteConnectionAfterCancelledTransaction(t *testing.T) {
	p := openFilePool(t)
	for i := range 50 {
		ctx, cancel := context.WithCancel(t.Context())
		tx, err := p.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO n (v) VALUES (0)"); err != nil {
			t.Fatal(err)
		}
		cancel()
		if err := tx.(gorm.TxCommitter).Commit(); !errors.Is(err, context.Canceled) && !errors.Is(err, sql.ErrTxDone) {
			t.Fatalf("round %d: commit after its context ended: %v", i, err)
		}
		start := time.Now()
		if _, err := p.ExecContext(t.Context(), "INSERT INTO n (v) VALUES (1)"); err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
		if took := time.Since(start); took > 5*time.Second {
			t.Fatalf("round %d: the next writer waited for %v", i, took)
		}
	}
	tx := begin(t, p)
	defer tx.Rollback()
	var cache, zeros, ones int
	if err := errors.Join(tx.QueryRowContext(t.Context(), "PRAGMA cache_size").Scan(&cache),
		tx.QueryRowContext(t.Context(), "SELECT COUNT(*) FILTER (WHERE v = 0), COUNT(*) FILTER (WHERE v = 1) FROM n").Scan(&zeros, &ones)); err != nil {
		t.Fatal(err)
	}
	if cache != -writeCacheKB || zeros != 0 || ones != 50 {
		t.Errorf("a cache of %d, %d rows of cancelled writers and %d of others", cache, zeros, ones)
	}
}

// The limit from which commits copy the WAL is set once, not with each write, and again
// on a new connection.
func TestWriteConnectionKeepsLimit(t *testing.T) {
	p := openFilePool(t)
	limit := func() (pages int64) {
		t.Helper()
		tx := begin(t, p)
		defer tx.Rollback()
		if err := tx.QueryRowContext(t.Context(), "PRAGMA wal_autocheckpoint").Scan(&pages); err != nil {
			t.Fatal(err)
		}
		return pages
	}
	if got := limit(); got != 1000 {
		t.Fatalf("a connection has a limit of %d pages by itself", got)
	}
	p.commitPages.Store(700)
	p.full.Store(true)
	for _, step := range []struct {
		kept, reopen bool
		want         int64
	}{{true, false, 0}, {true, true, 0}, {false, false, 700}, {false, true, 700}, {true, false, 0}} {
		p.kept.Store(step.kept)
		if step.reopen {
			p.writes.SetMaxIdleConns(0) // closes it
			p.writes.SetMaxIdleConns(2)
		}
		if got := limit(); got != step.want {
			t.Errorf("%+v: a writer has a limit of %d pages", step, got)
		}
		if got := p.writeLimit.Load(); got != step.want {
			t.Errorf("%+v: takes the limit for %d pages", step, got)
		}
	}
}

// Where the number of connections is limited, writers don't get one more. And another
// connection to a database in memory can have another database.
func TestWritersWithoutOwnConnection(t *testing.T) {
	limited := openFilePool(t)
	limited.DB.SetMaxOpenConns(1)
	memory, err := OpenSQLitePool("sqlite3", "file:"+t.Name()+"?mode=memory&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer memory.Close()
	memory.DB.SetMaxIdleConns(1)
	for name, p := range map[string]*SQLitePool{"limited": limited, "in memory": memory} {
		markConn(t, p.DB)
		tx := begin(t, p)
		if !hasMark(t, tx) {
			t.Errorf("%s: a transaction has a connection of its own", name)
		}
		if err := tx.Rollback(); err != nil {
			t.Error(err)
		}
	}
}

// A write that fails, since another process holds SQLite's lock or the disk is full,
// leaves nothing behind on the only connection that writers have.
func TestWriteConnectionAfterFailedWrites(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a.db")
	p, err := OpenSQLitePool("sqlite3", file+"?_busy_timeout=50&_journal_mode=WAL&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	write := func() error {
		tx, err := p.BeginTx(t.Context(), nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(t.Context(), "INSERT INTO n (v) VALUES (randomblob(100000))"); err != nil {
			return errors.Join(err, tx.(gorm.TxCommitter).Rollback())
		}
		return tx.(gorm.TxCommitter).Commit()
	}
	exec := func(on execer, query string) {
		t.Helper()
		if _, err := on.ExecContext(t.Context(), query); err != nil {
			t.Fatal(err)
		}
	}
	exec(p, "CREATE TABLE n (id INTEGER PRIMARY KEY, v BLOB)")
	other, err := sql.Open("sqlite3", file)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	other.SetMaxOpenConns(1)

	stored := 0
	for _, c := range []struct {
		name, want string
		on         execer
		begin, end string
	}{
		{"another process holds the lock", "database is locked", other, "BEGIN IMMEDIATE", "ROLLBACK"},
		{"the disk is full", "database or disk is full", p, "PRAGMA max_page_count=1", "PRAGMA max_page_count=1000000"},
	} {
		exec(c.on, c.begin)
		for range 3 {
			if err := write(); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: a write: %v", c.name, err)
			}
		}
		exec(c.on, c.end)
		for range 3 {
			if err := write(); err != nil {
				t.Errorf("%s, and no longer: a write: %v", c.name, err)
			}
			stored++
		}
	}
	var n int
	if err := other.QueryRow("SELECT COUNT(*) FROM n").Scan(&n); err != nil || n != stored {
		t.Errorf("another process sees %d of %d rows, %v", n, stored, err)
	}
}

// Without writes the connection for writers is closed, and the memory of its cache given
// back. The next write opens another one.
func TestIdleWriteConnectionIsClosed(t *testing.T) {
	memory := func() (kB int) {
		status, err := os.ReadFile("/proc/self/status")
		if err != nil {
			t.Skip(err)
		}
		_, after, _ := strings.Cut(string(status), "RssAnon:")
		if _, err := fmt.Sscan(after, &kB); err != nil {
			t.Skip("no RssAnon")
		}
		return kB
	}
	p := openFilePool(t)
	markConn(t, p)
	if _, err := p.ExecContext(t.Context(), `CREATE TABLE big AS WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 12000)
		SELECT randomblob(3500) AS v FROM n`); err != nil {
		t.Fatal(err)
	}
	reads, err := p.DB.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer reads.Close()
	runtime.LockOSThread() // malloc has memory for each thread
	defer runtime.UnlockOSThread()
	tx := begin(t, p)
	for from := 0; from < 12000; from += 40 {
		// What the other connection keeps lies in between, as in the server.
		for conn, last := range map[rowQuerier]int{tx: from + 39, reads: from} {
			var size int
			if err := conn.QueryRowContext(t.Context(), "SELECT SUM(length(v)) FROM big WHERE rowid BETWEEN ? + 1 AND ? + 1", from, last).Scan(&size); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	full := memory()

	tx = begin(t, p) // it isn't idle while someone writes
	p.rest.Reset(0)
	time.Sleep(50 * time.Millisecond)
	if !hasMark(t, tx) {
		t.Error("a transaction lost its connection")
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if open := p.writes.Stats().OpenConnections; open != 1 {
		t.Errorf("%d connections for writers after a write, want 1", open)
	}

	p.rest.Reset(0)
	for start := time.Now(); full-memory() < writeCacheKB*3/4; time.Sleep(10 * time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatalf("%d of %d kB were given back, and %d connections are open", full-memory(), full, p.writes.Stats().OpenConnections)
		}
	}
	tx = begin(t, p)
	defer tx.Rollback()
	if hasMark(t, tx) {
		t.Error("the connection wasn't closed")
	}
}
