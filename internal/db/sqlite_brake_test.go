package db

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// slowDisk makes p's database file sync as a disk does that takes perPage for
// each page of the WAL that was copied since its last sync.
func slowDisk(t *testing.T, p *SQLitePool, perPage time.Duration) {
	t.Helper()
	var synced int
	write := func() (total int, err error) {
		total, copied, err := p.checkpoint(t.Context(), "NOOP")
		if copied < synced {
			synced = 0 // the WAL started over
		}
		time.Sleep(time.Duration(total-synced) * perPage)
		return total, err
	}
	p.syncFile = func() error {
		_, copied, err := p.checkpoint(t.Context(), "NOOP")
		if copied < synced {
			synced = 0
		}
		time.Sleep(time.Duration(copied-synced) * perPage)
		synced = copied
		return err
	}
	// If a checkpoint gets to the end of the WAL, SQLite syncs before it looks
	// whether more was written. A read that doesn't see that stands for this.
	p.copyWAL = func(ctx context.Context, conn rowQuerier, mode string) (total, copied int, err error) {
		if mode == "PASSIVE" {
			read, err := p.DB.Conn(ctx)
			if err != nil {
				return 0, 0, err
			}
			defer read.Close()
			if _, err := read.ExecContext(ctx, "BEGIN DEFERRED"); err != nil {
				return 0, 0, err
			}
			defer func() { _, _ = read.ExecContext(context.WithoutCancel(ctx), "ROLLBACK") }()
			var n int
			if err := read.QueryRowContext(ctx, "SELECT COUNT(*) FROM (SELECT * FROM big LIMIT 1)").Scan(&n); err != nil {
				return 0, 0, err
			}
		}
		if _, err := write(); err != nil {
			return 0, 0, err
		}
		total, copied, err = checkpoint(ctx, conn, mode)
		synced = copied
		return total, copied, err
	}
}

// writeFor has n clients write for d, each again as soon as it is done, and
// returns how often they did and the longest time in which none was done.
func writeFor(t *testing.T, p *SQLitePool, n int, d time.Duration) (writes int, pause time.Duration, longest int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), d)
	defer cancel()
	var mu sync.Mutex
	var most atomic.Int64
	last := time.Now()
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			for ctx.Err() == nil {
				time.Sleep(time.Duration(n) * time.Millisecond) // a server does more than write
				_, err := p.ExecContext(ctx, "INSERT INTO big VALUES (hex(zeroblob(8000)))")
				if ctx.Err() != nil {
					return
				} else if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				writes++
				pause = max(pause, time.Since(last))
				last = time.Now()
				mu.Unlock()
			}
		})
	}
	for ctx.Err() == nil {
		if total, _, err := p.checkpoint(t.Context(), "NOOP"); err == nil {
			most.Store(max(most.Load(), int64(total)))
		}
		time.Sleep(5 * time.Millisecond)
	}
	wg.Wait()
	return writes, max(pause, time.Since(last)), int(most.Load())
}

// A disk that can't keep up slows writers down evenly. Otherwise the WAL grows
// for as long as a checkpoint runs, and then one commit copies it all.
func TestSlowDiskSlowsWriters(t *testing.T) {
	for _, clients := range []int{1, 16} {
		p := openWAL(t, "0")
		p.longWAL = 1500
		writePages(t, p, 1)
		slowDisk(t, p, 200*time.Microsecond) // 5,000 pages a second
		keepCheckpointed(t, p, 200)
		writes, pause, longest := writeFor(t, p, clients, 6*time.Second)
		t.Logf("%d clients: %d writes, at most %v without one, %d pages in the WAL", clients, writes, pause, longest)
		if longest > 4*p.longWAL {
			t.Errorf("%d clients: the WAL grew to %d pages", clients, longest)
		}
		if pause > time.Second {
			t.Errorf("%d clients: nobody could write for %v", clients, pause)
		}
		if writes < 2000 { // of about 6 pages each: what the disk can take is 5,000
			t.Errorf("%d clients: only %d writes", clients, writes)
		}
	}
}

// Who writes less than the disk can take is never held up, however long the WAL
// is. A backup leaves a long one.
func TestLongWALDoesNotSlowFewWrites(t *testing.T) {
	p := openWAL(t, "0")
	p.longWAL = 1000
	writePages(t, p, 1)
	slowDisk(t, p, 100*time.Microsecond)
	keepCheckpointed(t, p, 200)
	writePages(t, p, 150) // so that it knows the disk
	time.Sleep(3 * checkpointPause)
	rows, err := p.QueryContext(t.Context(), "SELECT v FROM big")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if !rows.Next() {
		t.Fatal(rows.Err())
	}
	for range 100 {
		if _, err := p.ExecContext(t.Context(), "INSERT INTO big VALUES (hex(zeroblob(30000)))"); err != nil {
			t.Fatal(err)
		}
	}
	if total, _, err := p.checkpoint(t.Context(), "NOOP"); err != nil || total < p.longWAL {
		t.Fatalf("the WAL has only %d pages: %v", total, err)
	}
	slow := 0
	for range 30 {
		time.Sleep(20 * time.Millisecond)
		start := time.Now()
		writePages(t, p, 1)
		if time.Since(start) > 10*time.Millisecond {
			slow++
		}
	}
	if slow > 5 { // of 30, on a machine that does other things too
		t.Errorf("%d of 30 writes were held up", slow)
	}
}

// Waiting for the disk ends when the client leaves, and not before: the limit for
// the write lock is for a writer that doesn't come to an end.
func TestSlowDiskGiveUp(t *testing.T) {
	p := openWAL(t, "0")
	p.longWAL = 100
	p.kept.Store(true)
	p.maxWait = 20 * time.Millisecond
	p.brake.copied(0, 1000, time.Second, true) // so writers get 350 pages a second
	p.brake.saw(10000, p.longWAL)
	write := func(ctx context.Context) (time.Duration, error) {
		start := time.Now()
		err := p.take(ctx)
		if err == nil {
			p.brake.saw(p.brake.total+50, p.longWAL)
			p.end()
		}
		return time.Since(start), err
	}
	if _, err := write(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if d, err := write(ctx); err != context.DeadlineExceeded || d > 100*time.Millisecond {
		t.Errorf("a client that left after 30 ms waited %v: %v", d, err)
	}
	if d, err := write(t.Context()); err != nil || d < 100*time.Millisecond {
		t.Errorf("waited %v: %v", d, err)
	}
	p.brake.saw(10, p.longWAL) // the WAL started over
	if d, err := write(t.Context()); err != nil || d > 100*time.Millisecond {
		t.Errorf("with a short WAL: waited %v: %v", d, err)
	}
	if err := p.take(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer p.end()
	if _, err := write(t.Context()); err != ErrWriteWait {
		t.Errorf("a writer that waited too long for another got %v", err)
	}
}

// While a read keeps the WAL from being copied, writers go on, if not as fast as
// the disk would let them, and it is reported. Afterwards the WAL starts over.
func TestLongReadDoesNotStopWriters(t *testing.T) {
	p := openWAL(t, "0")
	p.longWAL = 1000
	reports := make(chan int, 10)
	p.HeldUp = func(held time.Duration, total, copied int) { reports <- total - copied }
	writePages(t, p, 1)
	p.brake.copied(0, 3500, time.Second, true)
	keepCheckpointed(t, p, 200)
	rows, err := p.QueryContext(t.Context(), "SELECT v FROM big")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if !rows.Next() {
		t.Fatal(rows.Err())
	}
	writes, pause, longest := writeFor(t, p, 4, 3*time.Second)
	t.Logf("%d writes, at most %v without one, %d pages in the WAL", writes, pause, longest)
	if writes < 400 || pause > time.Second {
		t.Errorf("%d writes during a read, and at most %v without one", writes, pause)
	}
	if longest > 8*p.longWAL {
		t.Errorf("the WAL grew to %d pages", longest)
	}
	select {
	case left := <-reports:
		if left == 0 {
			t.Error("reported that everything is copied")
		}
	default:
		t.Error("nobody was told")
	}
	rows.Close()
	writeUntilStartedOver(t, p)
}

const walChildEnv = "COCOON_TEST_WAL_CHILD"

// TestWALChild is the other process of the tests below.
func TestWALChild(t *testing.T) {
	path, mode, ok := strings.Cut(os.Getenv(walChildEnv), "|")
	if !ok {
		t.Skip("run by other tests")
	}
	switch mode {
	case "lock": // would SQLite take itself for the only user here?
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		lock := syscall.Flock_t{Type: syscall.F_WRLCK, Start: 0x40000000 + 2, Len: 510} // SHARED_FIRST, SHARED_SIZE
		if err := syscall.FcntlFlock(f.Fd(), syscall.F_GETLK, &lock); err != nil {
			t.Fatal(err)
		}
		fmt.Println("holder", lock.Type != syscall.F_UNLCK, lock.Pid)
	case "die": // between a checkpoint and the sync that follows it
		p := openPool(t, path)
		write := func(n int) {
			writePages(t, p, 1)
			fmt.Println("wrote", n)
		}
		for n := range 60 {
			write(n)
		}
		// The checkpoint can't copy what is written after this read began. So SQLite
		// doesn't sync, and the WAL doesn't start over.
		rows, err := p.QueryContext(t.Context(), "SELECT v FROM big")
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		if !rows.Next() {
			t.Fatal(rows.Err())
		}
		write(60)
		p.syncFile = func() error {
			_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
			return nil
		}
		keepCheckpointed(t, p, 50)
		for n := 61; n < 2000; n++ { // an end, or a failure would fill the disk
			write(n)
		}
		t.Fatal("nothing was synced")
	case "die late": // likewise, after writers waited long enough for it, with synchronous=FULL
		conn, err := sql.Open("sqlite3", path+"?_busy_timeout=10000&_txlock=immediate&_synchronous=FULL&_journal_mode=WAL")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		p := NewSQLitePool(conn)
		p.longestStop = 50 * time.Millisecond
		p.commitPages.Store(100)
		var wrote atomic.Int64
		stopped := false
		p.copyWAL = func(ctx context.Context, conn rowQuerier, mode string) (int, int, error) {
			total, copied, err := checkpoint(ctx, conn, "NOOP")
			if stopped = conn != rowQuerier(p.DB) && total-copied >= 100; !stopped || err != nil {
				return checkpoint(ctx, conn, mode)
			}
			// All that the disk is sure to have of the database now.
			data, err := os.ReadFile(path)
			if err != nil {
				return 0, 0, err
			}
			if err := os.WriteFile(path+".synced", data, 0o600); err != nil {
				return 0, 0, err
			}
			rows, err := p.QueryContext(ctx, "SELECT v FROM big") // so SQLite doesn't sync
			if err != nil {
				return 0, 0, err
			}
			defer rows.Close()
			if !rows.Next() {
				return 0, 0, rows.Err()
			}
			for n := wrote.Load(); wrote.Load() < n+20; time.Sleep(time.Millisecond) {
			}
			return checkpoint(ctx, conn, mode)
		}
		p.syncFile = func() error {
			if stopped {
				_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
			}
			return nil
		}
		writePages(t, p, 1)
		keepCheckpointed(t, p, 50)
		for n := range 2000 {
			writePages(t, p, 1)
			fmt.Println("wrote", n)
			wrote.Add(1)
			time.Sleep(time.Millisecond)
		}
		t.Fatal("no writer waited too long")
	}
}

func walChild(t *testing.T, path, mode string) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestWALChild$", "-test.count=1")
	cmd.Env = append(os.Environ(), walChildEnv+"="+path+"|"+mode)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// Syncing the file must not cost SQLite its locks on it. Without them another
// process takes itself for the last user of the database and removes the WAL.
func TestSyncKeepsLocks(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	p := openPool(t, path)
	writePages(t, p, 1)
	keepCheckpointed(t, p, 100)
	writeFor(t, p, 4, time.Second) // several checkpoints, with writers beside them
	for range 3 {
		if err := p.syncFile(); err != nil {
			t.Fatal(err)
		}
	}
	out, err := walChild(t, path, "lock")
	if want := fmt.Sprintf("holder true %d\n", os.Getpid()); err != nil || !strings.Contains(out, want) {
		t.Fatalf("another process sees no lock: %v: %s", err, out)
	}
}

// A process that dies between a checkpoint and the sync loses nothing.
func TestKilledBeforeSync(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	out, err := walChild(t, path, "die")
	if err == nil || !strings.Contains(err.Error(), "killed") {
		t.Fatalf("the process was not killed: %v: %s", err, out)
	}
	wrote := strings.Count(out, "wrote ")
	p := openPool(t, path)
	var rows int
	var check string
	if err := p.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM big").Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if err := p.QueryRowContext(t.Context(), "PRAGMA integrity_check").Scan(&check); err != nil {
		t.Fatal(err)
	}
	if wrote <= 60 || rows < wrote || check != "ok" {
		t.Errorf("%d rows were written, %d are there: %s", wrote, rows, check)
	}
}

// A power loss while a checkpoint goes on beside the writers that had waited for it loses
// nothing with synchronous=FULL. The disk has the WAL then, and may have any of the pages
// that were copied since the database was last synced.
func TestPowerLossBesideWriters(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.db")
	out, err := walChild(t, path, "die late")
	if err == nil || !strings.Contains(err.Error(), "killed") {
		t.Fatalf("the process was not killed: %v: %s", err, out)
	}
	wrote := strings.Count(out, "wrote ")
	read := func(name string) []byte {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	copied, synced, wal := read(path), read(path+".synced"), read(path+"-wal")
	const page = 4096
	copies := 0
	for try := range 20 {
		data := slices.Clone(copied)
		for i := 0; i < len(copied); i += page {
			var old [page]byte // beyond its end the file has nothing yet
			copy(old[:], synced[min(i, len(synced)):])
			if !bytes.Equal(old[:], copied[i:i+page]) {
				copies++
				if try == 0 || try > 1 && rand.IntN(2) == 0 {
					copy(data[i:], old[:])
				}
			}
		}
		path := filepath.Join(dir, fmt.Sprint(try))
		for name, data := range map[string][]byte{path: data, path + "-wal": wal} {
			if err := os.WriteFile(name, data, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		p := openPool(t, path)
		var rows int
		var check string
		if err := p.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM big").Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if err := p.QueryRowContext(t.Context(), "PRAGMA integrity_check").Scan(&check); err != nil {
			t.Fatal(err)
		}
		if rows < wrote || check != "ok" {
			t.Errorf("%d rows were written, %d are there: %s", wrote, rows, check)
		}
	}
	if copies < 50 {
		t.Errorf("only %d pages were copied and not synced", copies/20)
	}
}

// The longer writers have had to wait for the disk, the longer one waits at most. Without
// that the WAL of a very slow disk grew without end.
func TestBrakePausesGrow(t *testing.T) {
	p := openWAL(t, "0")
	b := &p.brake
	b.copied(0, 1000, 10*time.Second, true)
	b.saw(10000, 100)
	for after, want := range map[time.Duration]time.Duration{
		0: longestBrake, longerBrake - time.Second: longestBrake, longerBrake: 2 * longestBrake, 3 * longerBrake: 8 * longestBrake,
		time.Hour: 1000 / 35 * time.Second, // all of it
	} {
		now := time.Now()
		b.last, b.owed, b.since = now, 1000, now.Add(-after)
		if d := b.next(now); d.Round(time.Second) != want.Round(time.Second) && d.Round(time.Second) != want+time.Second {
			t.Errorf("after %v a writer waits %v, want %v", after, d, want)
		}
	}
	b.saw(10, 100)
	b.saw(10000, 100)
	if d := time.Since(b.since); d > time.Minute {
		t.Errorf("the WAL started over, and writers have had to wait for %v", d)
	}
}

// Short reads at any time don't keep the WAL from starting over.
func TestSlowDiskWithReads(t *testing.T) {
	p := openWAL(t, "0")
	p.DB.SetMaxOpenConns(16)
	p.longWAL = 1500
	writePages(t, p, 1)
	slowDisk(t, p, 200*time.Microsecond)
	keepCheckpointed(t, p, 200)
	ctx, cancel := context.WithCancel(t.Context())
	var readers sync.WaitGroup
	for range 8 {
		readers.Go(func() {
			for ctx.Err() == nil {
				var n int
				if err := p.QueryRowContext(ctx, "SELECT SUM(length(v)) FROM big WHERE rowid < 300").Scan(&n); err != nil && ctx.Err() == nil {
					t.Error(err)
					return
				}
			}
		})
	}
	writes, pause, longest := writeFor(t, p, 4, 5*time.Second)
	cancel()
	readers.Wait()
	t.Logf("%d writes, at most %v without one, %d pages in the WAL", writes, pause, longest)
	if longest > 4*p.longWAL || pause > time.Second || writes < 1000 {
		t.Errorf("%d writes, at most %v without one, %d pages in the WAL", writes, pause, longest)
	}
}

// The next checkpoint begins with little left, but that doesn't mean that the disk
// keeps up.
func TestBrakeStaysOnUntilStartedOver(t *testing.T) {
	p := openWAL(t, "0")
	b := &p.brake
	for _, step := range []struct {
		what          string
		total, target int
		on            bool
	}{
		{"much is left", 1000, 0, true},
		{"a checkpoint of all of it began", 1010, 1000, true},
		{"the WAL started over", 100, 0, false},
		{"it is long again, and most of it copied", 1000, 990, false},
		{"too long", 1500, 1490, true},
	} {
		b.copies(step.target, 0)
		b.copied(step.target, 100, time.Second, true)
		if b.saw(step.total, 1000); b.on.Load() != step.on {
			t.Errorf("%s: writers have to wait: %v", step.what, b.on.Load())
		}
	}
}

// A checkpoint can take a minute, after an import on a spinning disk. Then a few
// writers a second add many pages meanwhile, but the disk is faster than they are.
func TestLongCheckpointDoesNotSlowFewWrites(t *testing.T) {
	p := openWAL(t, "0")
	b := &p.brake
	b.copied(0, 11000, 22*time.Second, true)
	b.copies(11000, 0)
	for _, step := range []struct {
		runs time.Duration // so 500 pages a second are copied
		on   bool
	}{{8 * time.Second, false}, {4 * time.Second, true}} {
		b.began = time.Now().Add(-step.runs)
		if b.saw(11000+3000, 10000); b.on.Load() != step.on {
			t.Errorf("3000 pages were added in %v: writers have to wait: %v", step.runs, b.on.Load())
		}
	}
}

// After an import the WAL is long, but others write little. The checkpoints get to
// its end by themselves, and nobody has to wait for the last one.
func TestFewWritesFindNoStop(t *testing.T) {
	p := openWAL(t, "0")
	slowDisk(t, p, 5*time.Millisecond)
	var stopped atomic.Int32 // the most pages that writers had to wait for
	copyWAL := p.copyWAL
	p.copyWAL = func(ctx context.Context, conn rowQuerier, mode string) (int, int, error) {
		if mode != "PASSIVE" {
			total, copied, err := p.checkpoint(ctx, "NOOP")
			if err != nil {
				return 0, 0, err
			}
			t.Logf("writers wait for %d pages", total-copied)
			stopped.Store(max(stopped.Load(), int32(total-copied)))
		}
		return copyWAL(ctx, conn, mode)
	}
	writePages(t, p, 150) // more than two seconds for the disk
	imported, _, err := p.checkpoint(t.Context(), "NOOP")
	if err != nil {
		t.Fatal(err)
	}
	p.longWAL = imported * 9 / 10
	keepCheckpointed(t, p, 100)
	var longest time.Duration
	writes := 0
	for start := time.Now(); time.Since(start) < 4*time.Second; writes++ {
		time.Sleep(50 * time.Millisecond)
		before := time.Now()
		if _, err = p.ExecContext(t.Context(), "INSERT INTO big VALUES ('small')"); err != nil {
			t.Fatal(err)
		}
		longest = max(longest, time.Since(before))
	}
	total, copied, err := p.checkpoint(t.Context(), "NOOP")
	t.Logf("%d pages, then %d writes, the longest took %v; %d pages in the WAL, %d copied: %v", imported, writes, longest, total, copied, err)
	if n := stopped.Load(); n > 10 { // the first pass leaves four times as many
		t.Errorf("writers had to wait for %d pages", n)
	}
	if total >= p.longWAL {
		t.Errorf("the WAL still has %d pages", total)
	}
}

// How fast the disk is has to be known before the WAL is long. A checkpoint that
// doesn't sync only tells how fast its cache is.
func TestFirstCheckpointSyncs(t *testing.T) {
	p := openWAL(t, "0")
	var syncs atomic.Int32
	p.syncFile = func() error { syncs.Add(1); return nil }
	p.copyWAL = func(ctx context.Context, conn rowQuerier, mode string) (int, int, error) {
		rows, err := p.QueryContext(ctx, "SELECT v FROM big") // what is newer can't be copied
		if err != nil {
			return 0, 0, err
		}
		defer rows.Close()
		if rows.Next(); rows.Err() != nil {
			return 0, 0, rows.Err()
		}
		if _, err := p.ExecContext(ctx, "INSERT INTO big VALUES ('meanwhile')"); err != nil {
			return 0, 0, err
		}
		return checkpoint(ctx, conn, mode) // without the end of the WAL, so SQLite doesn't sync
	}
	writePages(t, p, 1)
	keepCheckpointed(t, p, 10)
	for range 5 {
		writePages(t, p, 20)
		time.Sleep(2 * checkpointPause)
	}
	if n := syncs.Load(); n != 1 {
		t.Errorf("synced %d times, not once", n)
	}
}

// A server that starts with a long WAL doesn't know its disk yet. Writers must
// not wait for a checkpoint of all that.
func TestUnknownDiskTakesLong(t *testing.T) {
	p := openWAL(t, "0")
	if d := p.brake.takes(1); d < time.Minute {
		t.Errorf("expects one page to take %v", d)
	}
	// Few pages take longer each than many, so a large checkpoint says little about
	// them, and a small one after it all the more.
	p.brake.copied(0, 40000, 2*time.Second, true)
	if d := p.brake.takes(2000); d < 200*time.Millisecond {
		t.Errorf("expects a twentieth of the pages of two seconds to take %v", d)
	}
	p.brake.copied(0, 100, 50*time.Millisecond, true)
	if d := p.brake.takes(2000); d != time.Second {
		t.Errorf("expects 2000 pages to take %v, at 100 pages in 50 ms", d)
	}
	// Nor must they run ahead of it because what it took isn't known for sure.
	p.brake.copied(0, 1000, time.Second, false)
	if speed := p.brake.speed(time.Now()); speed != 1000 {
		t.Errorf("takes the disk for able to copy %.0f pages a second, not 1000", speed)
	}
}

// Where KeepCheckpointed runs, no commit copies a long WAL. After a long read the
// next one would get to do that for all that was written meanwhile.
func TestCommitsLeaveLongWAL(t *testing.T) {
	for _, kept := range []bool{false, true} {
		p := openWAL(t, "300")
		p.longWAL = 200
		p.kept.Store(kept)
		for range 100 {
			writePages(t, p, 1)
			tx := begin(t, p)
			if _, err := tx.ExecContext(t.Context(), "INSERT INTO big VALUES (hex(zeroblob(2000)))"); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if _, _, err := p.look(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		total, copied, err := p.checkpoint(t.Context(), "NOOP")
		if err != nil {
			t.Fatal(err)
		}
		if kept && (total < 400 || copied > 0) || !kept && total >= 310 {
			t.Errorf("kept %v: %d of %d pages copied", kept, copied, total)
		}
	}
}

// When KeepCheckpointed stops with an error, nobody waits for it any more, and the
// commits copy the WAL again: also those of a connection that left it to the routine.
func TestWithoutRoutineCommitsCopy(t *testing.T) {
	const limit = 400 // of the commits
	p := openWAL(t, strconv.Itoa(limit))
	p.longWAL = 100
	broken := errors.New("broken disk")
	var fails, copies atomic.Bool
	p.copyWAL = func(ctx context.Context, conn rowQuerier, mode string) (int, int, error) {
		if fails.Load() {
			return 0, 0, broken
		} else if !copies.Load() {
			mode = "NOOP" // as when a read is in the way
		}
		return checkpoint(ctx, conn, mode)
	}
	write := func(pages int) (total, copied int, took time.Duration) {
		t.Helper()
		start := time.Now()
		if _, err := p.ExecContext(t.Context(), `INSERT INTO big WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
			SELECT hex(randomblob(2000)) FROM n`, pages); err != nil {
			t.Fatal(err)
		}
		took = time.Since(start)
		total, copied, err := p.look(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return total, copied, took
	}
	leftAlone := func() {
		t.Helper()
		var total, copied int
		for range 4 {
			total, copied, _ = write(limit / 2)
		}
		if total < limit || copied > 0 {
			t.Fatalf("a commit copied the WAL instead of the routine: %d of %d pages", copied, total)
		}
		if !p.brake.on.Load() {
			t.Fatal("nobody waits for the disk")
		}
	}

	writePages(t, p, 1)
	p.DB.SetMaxOpenConns(2)                         // the routine has one, so all writes use the other
	p.brake.copied(0, 1000, 1000*time.Second, true) // on this disk a writer waits for as long as one may
	stopped := make(chan error, 1)
	go func() { stopped <- p.KeepCheckpointed(t.Context(), 50) }()
	for !p.kept.Load() {
		time.Sleep(time.Millisecond)
	}
	leftAlone()
	waited := make(chan error, 1)
	go func() { waited <- p.WaitForCheckpoint(t.Context(), 50) }()
	select {
	case err := <-waited:
		t.Fatalf("did not wait for the routine: %v", err)
	case <-time.After(4 * checkpointPause):
	}

	fails.Store(true)
	p.wake()
	if err := <-stopped; !errors.Is(err, broken) {
		t.Fatalf("the routine ended with: %v", err)
	}
	select {
	case err := <-waited:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("an import still waits for the routine, which has stopped")
	}
	p.wake() // it waits for a write, and nobody writes now
	if err := p.KeepCheckpointed(t.Context(), 50); !errors.Is(err, broken) {
		t.Fatalf("the routine ended with: %v", err)
	}
	// Such a commit copies everything, and the next one starts the WAL over.
	var longest int
	for i := range 20 {
		total, _, took := write(50)
		if took > 500*time.Millisecond {
			t.Errorf("a writer waited %v for a routine that doesn't run", took)
		}
		if i > 1 {
			longest = max(longest, total)
		}
	}
	if longest > limit+100 {
		t.Errorf("the WAL has up to %d pages, so commits don't copy it", longest)
	}

	fails.Store(false)
	keepCheckpointed(t, p, 50)
	leftAlone()
	copies.Store(true)
	p.wake()
	for start := time.Now(); p.brake.on.Load(); time.Sleep(checkpointPause) {
		if write(1); time.Since(start) > 10*time.Second {
			t.Fatal("the routine doesn't end the long WAL after it was started again")
		}
	}
}

// One large transaction doesn't make the writers after it wait for long.
func TestSlowDiskLargeWrite(t *testing.T) {
	p := openWAL(t, "0")
	p.longWAL = 100
	p.kept.Store(true)
	p.brake.copied(0, 1000, time.Second, true)
	p.brake.saw(10000, p.longWAL)
	start := time.Now()
	for i := range 3 {
		if err := p.take(t.Context()); err != nil {
			t.Fatalf("after %v: %v", time.Since(start), err)
		}
		if i == 0 {
			p.brake.saw(50000, p.longWAL) // it wrote much
		}
		p.end()
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("the next two writers waited %v", d)
	}
}
