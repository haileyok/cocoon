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
	for start := time.Now(); !p.kept.Load(); time.Sleep(time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatal("KeepCheckpointed did not start")
		}
	}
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

// writeUntilStartedOver writes until the WAL has started over. Usually that
// takes one round, but a checkpoint in the middle of one leaves its rest for
// later, if that is less than it waits for.
func writeUntilStartedOver(t *testing.T, p *SQLitePool) {
	t.Helper()
	before, _, err := p.checkpoint(t.Context(), "NOOP")
	if err != nil {
		t.Fatal(err)
	}
	total := before
	for range 50 {
		writePages(t, p, 60)
		time.Sleep(2 * checkpointPause)
		writePages(t, p, 1)
		if total, _, err = p.checkpoint(t.Context(), "NOOP"); err != nil {
			t.Fatal(err)
		}
		if total < before || total < 50 {
			return
		}
	}
	t.Fatalf("the WAL did not start over: it had %d pages and has %d", before, total)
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
		writePages(t, p, 30)
		writeUntilStartedOver(t, p)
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
	writeUntilStartedOver(t, p)
}

// Who writes much waits for the checkpoints. An open read can hold those up, and
// nobody else may write once it is done.
func TestWaitForCheckpoint(t *testing.T) {
	p := openWAL(t, "0")
	writePages(t, p, 100)
	waits := func(pages int) bool {
		ctx, cancel := context.WithTimeout(t.Context(), 4*checkpointPause)
		defer cancel()
		err := p.WaitForCheckpoint(ctx, pages)
		if err != nil && ctx.Err() == nil {
			t.Fatal(err)
		}
		return err != nil
	}
	if waits(50) {
		t.Error("waits although nobody copies the WAL")
	}
	rows, err := p.QueryContext(t.Context(), "SELECT v FROM big")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if !rows.Next() {
		t.Fatal(rows.Err())
	}
	writePages(t, p, 10)
	keepCheckpointed(t, p, 50)
	if !waits(50) {
		t.Error("did not wait for the pages after an open read")
	}
	if waits(1000) {
		t.Error("waits although the WAL is short enough")
	}
	if total, _, err := p.checkpoint(t.Context(), "NOOP"); err != nil || total < 100 {
		t.Fatalf("setup: %d pages, %v", total, err)
	}
	rows.Close()
	if waits(50) {
		t.Error("still waits although nothing is in the way")
	}
	writePages(t, p, 1)
	if total, _, err := p.checkpoint(t.Context(), "NOOP"); err != nil || total > 20 {
		t.Errorf("the WAL has %d pages after the next write, so it did not start over: %v", total, err)
	}
	if waits(1) {
		t.Error("waits for a WAL that KeepCheckpointed leaves alone because it is so short")
	}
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
	p.longWAL = 800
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

// A read that is open during the first checkpoint keeps the last pages out of
// the database file. Once it ends they follow with the next write, so that the
// WAL can start over, and not only when as many pages are waiting again.
func TestKeepCheckpointedAfterShortRead(t *testing.T) {
	p := openWAL(t, "0")
	keepCheckpointed(t, p, 200)
	writePages(t, p, 50) // some 150 pages: with 200 the WAL could start over before the read
	read, err := p.DB.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	for _, q := range []string{"BEGIN DEFERRED", "SELECT COUNT(*) FROM big"} {
		if _, err := read.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	writePages(t, p, 40)
	time.Sleep(4 * checkpointPause)
	before, copied, err := p.checkpoint(t.Context(), "NOOP")
	if err != nil {
		t.Fatal(err)
	}
	if before < 200 || copied == 0 || copied == before {
		t.Fatalf("with the read open the WAL has %d pages, %d of them copied: the test shows nothing", before, copied)
	}
	if _, err := read.ExecContext(t.Context(), "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	total := before
	for range 5 {
		writePages(t, p, 1)
		time.Sleep(4 * checkpointPause)
		if total, _, err = p.checkpoint(t.Context(), "NOOP"); err != nil {
			t.Fatal(err)
		}
	}
	if total >= before {
		t.Errorf("the WAL had %d pages and has %d", before, total)
	}
}

// A checkpoint takes no turn and waits for none, also when it is sent as any
// other statement: writers would wait until all of the WAL is copied.
func TestCheckpointTakesNoTurn(t *testing.T) {
	p := openWAL(t, "0")
	writePages(t, p, 100)
	p.maxWait = 50 * time.Millisecond
	holder := begin(t, p)
	for _, q := range []string{"PRAGMA wal_checkpoint", "PRAGMA wal_checkpoint(PASSIVE)", "pragma main.wal_checkpoint(passive)"} {
		if _, err := p.ExecContext(t.Context(), q); err != nil {
			t.Errorf("%s: %v", q, err)
		}
	}
	if _, _, err := p.checkpoint(t.Context(), "PASSIVE"); err != nil {
		t.Error(err)
	}
	if err := holder.Rollback(); err != nil {
		t.Fatal(err)
	}
	if total, copied, err := p.checkpoint(t.Context(), "NOOP"); err != nil || copied != total || total < 100 {
		t.Errorf("%d of %d pages were copied: %v", copied, total, err)
	}
}
