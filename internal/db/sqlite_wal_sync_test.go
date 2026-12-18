package db

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// keepSynced runs KeepSynced until the test ends. Each sync goes to the channel, before
// what the test does with it.
func keepSynced(t *testing.T, p *SQLitePool, sync func(name string) error) <-chan string {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	syncs, done := make(chan string, 100), make(chan error, 1)
	p.syncWAL = func(name string) error {
		syncs <- name
		return sync(name)
	}
	wal := walOf(t, p)
	go func() { done <- p.KeepSynced(ctx, wal) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("KeepSynced: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("KeepSynced did not stop")
		}
	})
	return syncs
}

func walOf(t *testing.T, p *SQLitePool) string {
	t.Helper()
	wal, _, err := p.WALToSync(t.Context())
	if err != nil || wal == "" {
		t.Fatalf("WALToSync: %q, %v", wal, err)
	}
	return wal
}

func waitForSync(t *testing.T, syncs <-chan string) {
	t.Helper()
	select {
	case <-syncs:
	case <-time.After(10 * time.Second):
		t.Fatal("the WAL was not synced")
	}
}

// The WAL is synced soon after a write, once for all that come within a second, and not
// when nothing changed.
func TestKeepSynced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	p := openPool(t, path)
	writePages(t, p, 1)
	syncs := keepSynced(t, p, syncWAL)
	select { // what was there before
	case name := <-syncs:
		if name != path+"-wal" {
			t.Errorf("synced %s", name)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the WAL was not synced at the start")
	}
	quiet := func(why string) {
		t.Helper()
		select {
		case <-syncs:
			t.Errorf("synced %s", why)
		case <-time.After(walSyncDelay * 3 / 2):
		}
	}
	quiet("without a write")
	if _, err := p.ExecContext(t.Context(), "DELETE FROM n WHERE id = 5"); err != nil {
		t.Fatal(err)
	}
	if err := begin(t, p).Commit(); err != nil {
		t.Fatal(err)
	}
	quiet("after writers that changed nothing")

	start := time.Now()
	writePages(t, p, 1)
	for range 5 {
		time.Sleep(walSyncDelay / 10)
		tx := begin(t, p)
		if _, err := tx.ExecContext(t.Context(), "INSERT INTO n (v) VALUES (1)"); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	waitForSync(t, syncs)
	if took := time.Since(start); took < walSyncDelay/2 || took > 5*walSyncDelay {
		t.Errorf("synced after %v", took)
	}
	quiet("twice for the same writes")
}

// A disk that doesn't answer holds up neither writers nor the end of KeepSynced, and gets
// no second sync.
func TestWritersDoNotWaitForWALSync(t *testing.T) {
	p := openPool(t, filepath.Join(t.TempDir(), "a.db"))
	writePages(t, p, 1)
	var syncs atomic.Int32
	began, answer := make(chan struct{}, 10), make(chan struct{})
	p.syncWAL = func(name string) error {
		syncs.Add(1)
		began <- struct{}{}
		<-answer
		return syncWAL(name)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	wal := walOf(t, p)
	go func() { done <- p.KeepSynced(ctx, wal) }()
	<-began
	var longest time.Duration
	for start := time.Now(); time.Since(start) < 2*walSyncDelay; time.Sleep(10 * time.Millisecond) {
		one := time.Now()
		writePages(t, p, 1)
		longest = max(longest, time.Since(one))
	}
	if longest > walSyncDelay {
		t.Errorf("a write took %v while the WAL was synced", longest)
	}
	if n := syncs.Load(); n != 1 {
		t.Errorf("%d syncs at a time", n)
	}
	answer <- struct{}{}
	select {
	case <-began: // it can't know if the first one had those writes
	case <-time.After(10 * time.Second):
		t.Fatal("what was written meanwhile was not synced")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(10 * time.Second):
		t.Error("KeepSynced waits for the disk at its end")
	}
	close(answer)
}

// A failure is returned. The next call syncs again, though nothing was written since.
func TestKeepSyncedFails(t *testing.T) {
	p := openPool(t, filepath.Join(t.TempDir(), "a.db"))
	writePages(t, p, 1)
	broken := errors.New("the disk is broken")
	p.syncWAL = func(string) error { return broken }
	if err := p.KeepSynced(t.Context(), walOf(t, p)); err != broken {
		t.Errorf("KeepSynced returned %v, want %v", err, broken)
	}
	waitForSync(t, keepSynced(t, p, syncWAL))
	if err := syncWAL(filepath.Join(t.TempDir(), "none")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("syncing a file that isn't there: %v", err)
	}
}

func TestWALToSyncNotNeeded(t *testing.T) {
	for name, dsn := range map[string]string{
		"synchronous=FULL": filepath.Join(t.TempDir(), "a.db") + "?_synchronous=FULL&_journal_mode=WAL",
		"in memory":        ":memory:?_synchronous=NORMAL",
		"without a WAL":    filepath.Join(t.TempDir(), "b.db") + "?_synchronous=NORMAL&_journal_mode=DELETE",
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := sql.Open("sqlite3", dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			p := NewSQLitePool(conn)
			if wal, beside, err := p.WALToSync(t.Context()); wal != "" || beside || err != nil {
				t.Errorf("%q, %v, %v", wal, beside, err)
			}
		})
	}
}

// A power loss loses only what was written after the last sync began, and those are about
// a second apart. The disk has nothing else for sure: no checkpoint runs here, so
// SQLite syncs nothing.
func TestPowerLossLosesASecond(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.db")
	p := openPool(t, path)
	writePages(t, p, 1)
	if _, _, err := p.checkpoint(t.Context(), "TRUNCATE"); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var stored []byte // of the WAL
	var synced time.Time
	keepSynced(t, p, func(name string) error {
		start := time.Now()
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		if err := syncWAL(name); err != nil {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		stored, synced = data, start
		return nil
	})
	var wrote []time.Time // when each write was done
	var stopped time.Time
	for start := time.Now(); time.Since(start) < 5*walSyncDelay/2; time.Sleep(20 * time.Millisecond) {
		writePages(t, p, 1)
		wrote = append(wrote, time.Now())
		stopped = time.Now()
	}
	mu.Lock()
	defer mu.Unlock()
	if ago := stopped.Sub(synced); ago > 5*walSyncDelay/2 {
		t.Errorf("the last sync was %v before the power loss", ago)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	after := func(wal []byte) (rows int) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "a.db")
		for name, data := range map[string][]byte{path: data, path + "-wal": wal} {
			if err := os.WriteFile(name, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var check string
		p := openPool(t, path)
		if err := p.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM big").Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if err := p.QueryRowContext(t.Context(), "PRAGMA integrity_check").Scan(&check); err != nil || check != "ok" {
			t.Errorf("integrity_check: %s, %v", check, err)
		}
		return rows - 1 // the first is older
	}
	if rows := after(nil); rows != 0 {
		t.Errorf("%d rows are in the database file already, so this test shows nothing", rows)
	}
	rows := after(stored)
	if rows == 0 || rows > len(wrote) {
		t.Fatalf("%d rows of %d are left", rows, len(wrote))
	}
	if rows < len(wrote) && wrote[rows].Before(synced) {
		t.Errorf("the disk lacks what was written %v before the last sync", synced.Sub(wrote[rows]))
	}
}
