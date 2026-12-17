package db

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// keepCheckpointed runs KeepCheckpointed until the test ends.
func keepCheckpointed(t *testing.T, p *SQLitePool, pages int) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- p.KeepCheckpointed(ctx, pages) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("KeepCheckpointed: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("KeepCheckpointed did not stop")
		}
	})
}

// openWAL opens a database whose commits checkpoint at limit pages, 0 for never.
func openWAL(t *testing.T, limit string) *SQLitePool {
	t.Helper()
	p := openPool(t, filepath.Join(t.TempDir(), "a.db"))
	p.DB.SetMaxOpenConns(4)
	for range 4 { // a setting of each connection
		c, err := p.DB.Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		if _, err := c.ExecContext(t.Context(), "PRAGMA wal_autocheckpoint="+limit); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func writePages(t *testing.T, p *SQLitePool, n int) {
	t.Helper()
	if _, err := p.ExecContext(t.Context(), "CREATE TABLE IF NOT EXISTS big (v TEXT)"); err != nil {
		t.Fatal(err)
	}
	for range n {
		if _, err := p.ExecContext(t.Context(), "INSERT INTO big VALUES (?)", strings.Repeat("x", 4000)); err != nil {
			t.Fatal(err)
		}
	}
}

// waitForWAL waits until the WAL is as ok wants it.
func waitForWAL(t *testing.T, p *SQLitePool, what string, ok func(total, copied int) bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		total, copied, err := p.checkpoint(t.Context(), "NOOP")
		if err != nil {
			t.Fatal(err)
		}
		if ok(total, copied) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: the WAL has %d pages, %d of them copied", what, total, copied)
		}
	}
}

// What was written is copied once it is enough, and then the WAL starts over.
// No commit checkpoints here.
func TestKeepCheckpointed(t *testing.T) {
	p := openWAL(t, "0")
	keepCheckpointed(t, p, 50)
	writePages(t, p, 10)
	time.Sleep(3 * checkpointPause)
	if _, copied, err := p.checkpoint(t.Context(), "NOOP"); err != nil || copied != 0 {
		t.Errorf("%d pages were copied too early: %v", copied, err)
	}
	for range 5 {
		writePages(t, p, 60)
		waitForWAL(t, p, "after writing", func(total, copied int) bool { return total == copied })
		writePages(t, p, 1)
		waitForWAL(t, p, "after the next write", func(total, copied int) bool { return total < 50 })
	}
}

// Something that reads for long keeps the WAL from being copied and started
// over, but not writers from writing. Once it is done, so is the WAL.
func TestKeepCheckpointedWithOpenRead(t *testing.T) {
	p := openWAL(t, "0")
	writePages(t, p, 20)
	rows, err := p.QueryContext(t.Context(), "SELECT v FROM big")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if !rows.Next() {
		t.Fatal(rows.Err())
	}
	keepCheckpointed(t, p, 50)
	writePages(t, p, 200)
	time.Sleep(3 * checkpointPause)
	if total, copied, err := p.checkpoint(t.Context(), "NOOP"); err != nil || copied >= 200 || total < 200 {
		t.Errorf("with a read open, %d of %d pages were copied: %v", copied, total, err)
	}
	n := 1
	for rows.Next() {
		n++
	}
	if err := rows.Err(); err != nil || n != 20 {
		t.Errorf("the read saw %d rows, want the 20 from before: %v", n, err)
	}
	rows.Close()
	writePages(t, p, 60)
	waitForWAL(t, p, "after the read", func(total, copied int) bool { return total == copied })
	writePages(t, p, 1)
	waitForWAL(t, p, "after the next write", func(total, copied int) bool { return total < 50 })
}

// A checkpoint doesn't wait for an open transaction, nor a transaction for it.
func TestCheckpointDuringTransaction(t *testing.T) {
	p := openWAL(t, "0")
	writePages(t, p, 100)
	tx := begin(t, p)
	if _, err := tx.ExecContext(t.Context(), "INSERT INTO big VALUES ('uncommitted')"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	total, copied, err := p.checkpoint(t.Context(), "PASSIVE")
	if err != nil || copied != total || total < 100 {
		t.Errorf("%d of %d pages were copied: %v", copied, total, err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the checkpoint took %v", d)
	}
	if err := tx.Commit(); err != nil {
		t.Error(err)
	}
}

// The WAL starts over although something is written during every checkpoint,
// as long as there are gaps. A checkpoint that went by the length the WAL had
// when it began would always leave the newest pages, and the WAL would grow
// until a commit has to checkpoint it.
func TestKeepCheckpointedWhileWriting(t *testing.T) {
	p := openWAL(t, "0")
	keepCheckpointed(t, p, 200)
	// On a busy machine a checkpoint can be slow enough for the WAL to get long
	// all the same, so one good second will do.
	for range 5 {
		written, longest := 0, 0
		for start := time.Now(); time.Since(start) < time.Second; time.Sleep(time.Millisecond) {
			writePages(t, p, 5)
			written += 10 // the record's page and the table's last
			total, _, err := p.checkpoint(t.Context(), "NOOP")
			if err != nil {
				t.Fatal(err)
			}
			longest = max(longest, total)
		}
		t.Logf("%d pages written, the WAL had at most %d", written, longest)
		if longest < 1500 && written > 3000 {
			return
		}
	}
	t.Error("the WAL did not start over")
}
