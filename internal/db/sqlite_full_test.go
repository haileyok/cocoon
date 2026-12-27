package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mattn/go-sqlite3"
)

// fullPool is a pool with synchronous=FULL whose commits copy the WAL at limit pages.
// It notes each checkpoint of KeepCheckpointed, which takes at least as long as delay:
// one for which writers wait as RESTART.
// Each commit takes at least as long as sync.
type fullPool struct {
	*SQLitePool
	delay atomic.Int64
	sync  atomic.Int64
	began atomic.Int64 // commits, before the disk has to write anything for them
	busy  atomic.Bool  // a checkpoint is under way

	mu    sync.Mutex
	modes []string
	pages []int // the length of the WAL then
}

func openFull(t *testing.T, limit int) *fullPool {
	t.Helper()
	p := &fullPool{SQLitePool: openWAL(t, strconv.Itoa(limit))}
	var conns [4]*sql.Conn // all of them, as each has its own setting
	for i := range conns {
		var err error
		if conns[i], err = p.DB.Conn(t.Context()); err != nil {
			t.Fatal(err)
		}
		if _, err := conns[i].ExecContext(t.Context(), "PRAGMA synchronous=FULL"); err != nil {
			t.Fatal(err)
		}
		_ = conns[i].Raw(func(c any) error {
			c.(*sqlite3.SQLiteConn).RegisterCommitHook(func() int {
				p.began.Add(1)
				time.Sleep(time.Duration(p.sync.Load()))
				return 0
			})
			return nil
		})
	}
	for _, c := range conns {
		c.Close()
	}
	p.copyWAL = func(ctx context.Context, conn rowQuerier, mode string) (int, int, error) {
		if mode == "RESTART" { // copies nothing, but is for after the last one
			return checkpoint(ctx, conn, mode)
		}
		if conn != rowQuerier(p.DB) {
			mode = "RESTART"
		}
		p.busy.Store(true)
		defer p.busy.Store(false)
		time.Sleep(time.Duration(p.delay.Load()))
		total, copied, err := checkpoint(ctx, conn, "PASSIVE")
		p.mu.Lock()
		defer p.mu.Unlock()
		if n := len(p.modes) - 1; mode == "PASSIVE" || n < 0 || p.modes[n] != mode || p.pages[n] != total { // else it tries again
			p.modes, p.pages = append(p.modes, mode), append(p.pages, total)
		}
		return total, copied, err
	}
	writePages(t, p.SQLitePool, 1)
	return p
}

// add writes so many pages in one transaction.
func (p *fullPool) add(t *testing.T, pages int) (total, copied int) {
	t.Helper()
	tx := begin(t, p.SQLitePool)
	if _, err := tx.ExecContext(t.Context(), `INSERT INTO big WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		SELECT hex(randomblob(2000)) FROM n`, pages); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	total, copied, err := p.checkpoint(t.Context(), "NOOP")
	if err != nil {
		t.Fatal(err)
	}
	return total, copied
}

// next writes a little at a time until KeepCheckpointed has made n more checkpoints
// than next has returned so far.
func (p *fullPool) next(t *testing.T, n int) (modes []string, pages []int) {
	t.Helper()
	for start := time.Now(); ; {
		p.add(t, 60)
		for time.Sleep(2 * checkpointPause); p.busy.Load(); {
			time.Sleep(time.Millisecond)
		}
		p.mu.Lock()
		if modes, pages = p.modes, p.pages; len(modes) >= n {
			p.modes, p.pages = modes[n:], pages[n:]
			p.mu.Unlock()
			return modes[:n], pages[:n]
		}
		p.mu.Unlock()
		if time.Since(start) > 30*time.Second {
			t.Fatalf("made %d checkpoints, not %d", len(modes), n)
		}
	}
}

// With synchronous=FULL a slow disk copies the WAL while writers wait, as a commit
// would, and a fast one beside them. Which one it is shows by and by, and may change.
func TestFullCopiesBesideCommitsOnFastDisk(t *testing.T) {
	const limit = 200
	p := openFull(t, limit)
	p.besideUntil = time.Second
	keepCheckpointed(t, p.SQLitePool, 50)
	// expect makes n checkpoints. Or without n as many as it takes until one is as
	// expected, and returns how many pages the others copied.
	expect := func(beside bool, n int, when string) (copied int) {
		t.Helper()
		for i := 0; i < n || n == 0; i++ {
			modes, pages := p.next(t, 1)
			if is := modes[0] == "PASSIVE"; is != (pages[0] < limit) {
				t.Fatalf("%s: checkpoint %d was %s at %d pages", when, i+1, modes[0], pages[0])
			} else if is == beside && n == 0 {
				return copied
			} else if is != beside && n > 0 {
				t.Fatalf("%s: checkpoint %d of %d was %s", when, i+1, n, modes[0])
			}
			copied += pages[0]
		}
		return copied
	}
	p.sync.Store(int64(2 * shortSync))
	if modes, pages := p.next(t, 1); modes[0] != "PASSIVE" || pages[0] < limit {
		t.Errorf("without knowing the disk, the first checkpoint was %s at %d pages", modes[0], pages[0])
	}
	expect(false, besideAfter+2, "the disk copies fast and commits take long")
	p.sync.Store(0)
	if copied := expect(true, 0, "the disk is fast"); copied < besideAfter*limit {
		t.Errorf("knew that the disk is fast after %d pages", copied)
	}
	expect(true, 4, "the disk is fast")
	p.delay.Store(int64(600 * time.Millisecond))
	if copied := expect(false, 0, "commits and checkpoints get in each other's way"); copied < besideAfter*limit {
		t.Errorf("knew that commits and checkpoints are in each other's way after %d pages", copied)
	}
	expect(false, 2*besideAfter, "they were in each other's way")
}

func TestBesideCommits(t *testing.T) {
	const pages = 10000
	fast, slow, clash := besideFrom-1, besideFrom+1, besideUntil+pages // for each of them while writers wait, and beside commits
	d := func(ds ...time.Duration) []time.Duration { return ds }
	for _, c := range []struct {
		name  string
		takes []time.Duration
		on    bool
	}{
		{"unknown", nil, false},
		{"fast", d(fast, fast, fast), true},
		{"not sure yet", d(fast, fast), false},
		{"fast with a slow moment", d(fast, fast, slow, fast, fast), false},
		{"slow", d(slow, slow, slow, slow), false},
		{"fast, then neither", d(fast, fast, fast, slow, besideUntil, besideUntil, besideUntil), true},
		{"fast, then in the way", d(fast, fast, fast, clash, clash, clash), false},
		{"fast, then in the way for a moment", d(fast, fast, fast, clash, clash, slow, clash, clash), true},
		{"in the way, then fast", d(fast, fast, fast, clash, clash, clash, fast, fast, fast, fast), false},
		{"in the way, then fast for long", append(d(fast, fast, fast, clash, clash, clash), slices.Repeat(d(fast), 4*besideAfter)...), true},
	} {
		for _, parts := range []int{1, 50} { // one checkpoint, or many small ones
			b := newBesideCommits(true, pages, &commitTimes{})
			for _, takes := range c.takes {
				b.commits.add(0, 1)
				b.see(0, time.Hour) // a read kept it from copying
				for range parts {
					b.see(pages/parts, takes/time.Duration(parts))
				}
			}
			if b.on != c.on {
				t.Errorf("%s, in %d parts: copies beside the commits: %v", c.name, parts, b.on)
			}
		}
	}

	for long, on := range map[int]bool{0: true, 5: true, 6: false, 20: false} { // of 20 commits
		b := newBesideCommits(true, pages, &commitTimes{})
		for range besideAfter {
			for i := range 20 {
				b.commits.add(map[bool]time.Duration{true: shortSync + 1, false: shortSync}[i < long], 0)
			}
			b.see(pages, fast)
		}
		if b.on != on {
			t.Errorf("with %d of 20 commits long: copies beside the commits: %v", long, b.on)
		}
	}

	// Many changes stored at once have many pages. What the disk does with few of them
	// decides, on each of these as with single commits.
	for _, disk := range []struct {
		name       string
		sync, page time.Duration
		on         bool
	}{
		{"SATA SSD", 1100 * time.Microsecond, 17 * time.Microsecond, true},
		{"cheap SSD", 3300 * time.Microsecond, 20 * time.Microsecond, true},
		{"spinning disk", 8300 * time.Microsecond, 40 * time.Microsecond, false},
		{"fast spinning disk", 8300 * time.Microsecond, 15 * time.Microsecond, false},
	} {
		for _, each := range []int{5, 60, 200, 450, 600} {
			b := newBesideCommits(true, pages, &commitTimes{})
			for range besideAfter {
				for range pages / each {
					b.commits.add(disk.sync+time.Duration(each)*disk.page, each)
				}
				b.see(pages, fast)
			}
			if b.on != disk.on {
				t.Errorf("%s, %d pages at once: copies beside the commits: %v", disk.name, each, b.on)
			}
		}
	}

	// Commits that are too large to tell change nothing.
	b := newBesideCommits(true, pages, &commitTimes{})
	for i := range 2*besideAfter - 1 {
		b.commits.add(time.Millisecond, 1+maxPages*(i%2))
		b.see(pages, fast)
		if i == 2*besideAfter-3 && b.on {
			t.Error("decided without a commit that tells")
		}
	}
	if !b.on {
		t.Error("forgot what small commits told")
	}

	b = newBesideCommits(false, pages, &commitTimes{}) // without FULL commits don't wait for the disk
	for range 5 {
		b.see(pages, clash)
	}
	if !b.on {
		t.Error("lets writers wait without synchronous=FULL")
	}
}

// The time that a commit may take depends on how many pages it added to the WAL.
func TestTimedCommitCountsItsPages(t *testing.T) {
	p := openFull(t, 0)
	check := func(when string, pages int, long int64) {
		t.Helper()
		p.commits.wanted.Store(false)
		if pages > 0 {
			p.add(t, pages)
		}
		p.commits.wanted.Store(true)
		p.commits.all.Store(0)
		p.commits.long.Store(0)
		p.timed(2 * shortSync)
		if p.commits.all.Load() != 1 || p.commits.long.Load() != long {
			t.Errorf("%s: %d commits, %d of them long, want 1 and %d", when, p.commits.all.Load(), p.commits.long.Load(), long)
		}
	}
	check("many pages", 400, 0)
	check("no page more", 0, 1)
	check("few pages", 30, 1)
	if _, _, err := checkpoint(t.Context(), p.DB, "RESTART"); err != nil {
		t.Fatal(err)
	}
	check("many in a WAL that started over", 300, 0)
}

// Where copying takes longer than writers may wait, they go on beside it. Then they only
// wait for the rest, until it is time to see if that has changed.
func TestFullSlowDiskDoesNotStopWriters(t *testing.T) {
	const limit = 100
	const perPage = 10 * time.Millisecond
	p := openFull(t, limit)
	p.longestStop = 60 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	copyWAL := p.copyWAL
	var full, stops atomic.Int64 // checkpoints of a WAL that had started over
	p.copyWAL = func(ctx context.Context, conn rowQuerier, mode string) (int, int, error) {
		if mode == "PASSIVE" {
			total, copied, err := p.checkpoint(ctx, "NOOP")
			if err != nil {
				return 0, 0, err
			}
			stop := total-copied >= limit && conn != rowQuerier(p.DB)
			if total-copied >= limit {
				full.Add(1)
			}
			if stop {
				stops.Add(1)
			}
			// Nobody commits when a stop begins. How long a write takes wouldn't tell
			// if one had to wait for all of it: a sync of the real disk can take as long.
			began := p.began.Load()
			time.Sleep(time.Duration(total-copied) * perPage)
			if stop && p.began.Load() == began && ctx.Err() == nil {
				t.Errorf("writers waited until all %d pages were copied", total-copied)
			}
		}
		return copyWAL(ctx, conn, mode)
	}
	keepCheckpointed(t, p.SQLitePool, 50)

	var wg sync.WaitGroup
	var writes, longest atomic.Int64
	for range 4 {
		wg.Go(func() {
			for ctx.Err() == nil {
				start := time.Now()
				if _, err := p.ExecContext(t.Context(), "INSERT INTO n (v) VALUES (1)"); err != nil {
					t.Error(err)
					return
				}
				writes.Add(1)
				if took := int64(time.Since(start)); took > longest.Load() {
					longest.Store(took)
				}
				time.Sleep(25 * time.Millisecond)
			}
		})
	}
	wg.Wait()

	t.Logf("%d writes, the longest %v; %d of %d checkpoints stopped writers", writes.Load(), time.Duration(longest.Load()), stops.Load(), full.Load())
	if full.Load() < 5 || stops.Load() > 1+full.Load()/slowFor {
		t.Errorf("%d of %d checkpoints stopped writers", stops.Load(), full.Load())
	}
}

// While a read is open, checkpoints can't get to the end. Writers don't stop for one
// again and again then.
func TestFullLongReadDoesNotStopWriters(t *testing.T) {
	p := openFull(t, 200)
	rows, err := p.QueryContext(t.Context(), "SELECT v FROM big UNION ALL SELECT v FROM big")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if !rows.Next() {
		t.Fatal(rows.Err())
	}
	keepCheckpointed(t, p.SQLitePool, 50)
	modes, _ := p.next(t, 12)
	stops := 0
	for _, m := range modes {
		if m != "PASSIVE" {
			stops++
		}
	}
	if stops > 2 {
		t.Errorf("writers had to stop for %d of %d checkpoints that couldn't end: %v", stops, len(modes), modes)
	}
	rows.Close()
	writeUntilStartedOver(t, p.SQLitePool)
}

// Nobody waits for the copying of a WAL that was long at the start.
func TestFullStartWithLongWAL(t *testing.T) {
	p := openFull(t, 0)
	p.add(t, 1000)
	p.commitPages.Store(200)
	keepCheckpointed(t, p.SQLitePool, 50)
	if modes, pages := p.next(t, 2); modes[0] != "PASSIVE" || pages[0] < 1000 {
		t.Errorf("the first checkpoint was %s at %d pages", modes[0], pages[0])
	}
}

// Commits leave the WAL to KeepCheckpointed as long as it runs.
func TestFullCommitsCopyOnlyWithoutRoutine(t *testing.T) {
	const limit = 200
	p := openFull(t, limit)
	p.DB.SetMaxOpenConns(2) // the routine has one, so all writes use the other
	broken := errors.New("broken disk")
	var fails atomic.Bool
	p.copyWAL = func(ctx context.Context, conn rowQuerier, _ string) (int, int, error) {
		if fails.Load() {
			return 0, 0, broken
		}
		return checkpoint(ctx, conn, "NOOP")
	}
	stopped := make(chan error, 1)
	go func() { stopped <- p.KeepCheckpointed(t.Context(), 50) }()
	for !p.kept.Load() {
		time.Sleep(time.Millisecond)
	}
	for range 5 {
		if total, copied := p.add(t, 100); copied > 0 {
			t.Fatalf("a commit copied %d of %d pages", copied, total)
		}
	}
	fails.Store(true)
	p.wake()
	if err := <-stopped; !errors.Is(err, broken) {
		t.Fatalf("the routine ended with: %v", err)
	}
	for i := range 10 {
		if total, _ := p.add(t, 50); i > 1 && total > limit+100 {
			t.Fatalf("the WAL has %d pages, so commits don't copy it", total)
		}
	}
}

// When the last page is copied, the next writer starts the WAL over. Until it commits
// SQLite says that there are no pages, and none copied. That isn't a read which keeps
// the checkpoint from copying: the next one lets writers wait again. And it waits until
// the WAL is long again.
func TestFullCheckpointAfterWALStartedOver(t *testing.T) {
	for _, committed := range []bool{false, true} {
		t.Run(fmt.Sprintf("committed=%v", committed), func(t *testing.T) {
			const limit = 200
			p := openFull(t, limit)
			var file string
			if err := p.DB.QueryRowContext(t.Context(), "SELECT file FROM pragma_database_list WHERE name = 'main'").Scan(&file); err != nil {
				t.Fatal(err)
			}
			// It doesn't wait for its turn, as another process wouldn't. With so
			// small a cache it writes to the WAL before it commits.
			other, err := sql.Open("sqlite3", file+"?_busy_timeout=5000&_cache_size=5")
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			other.SetMaxOpenConns(1)
			exec := func(query string) {
				if _, err := other.ExecContext(t.Context(), query); err != nil {
					t.Errorf("%s: %v", query, err)
				}
			}
			copyWAL, started := p.copyWAL, false
			p.copyWAL = func(ctx context.Context, conn rowQuerier, mode string) (int, int, error) {
				total, copied, err := copyWAL(ctx, conn, mode)
				if !started && mode == "RESTART" && total == copied {
					started = true
					exec("BEGIN IMMEDIATE")
					exec("INSERT INTO big WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 50) SELECT hex(randomblob(2000)) FROM n")
					if committed {
						exec("COMMIT")
					} else {
						time.AfterFunc(100*time.Millisecond, func() { exec("COMMIT") })
					}
					if total, copied, err := p.checkpoint(ctx, "NOOP"); (total > 0) != committed || total >= limit || copied != 0 || err != nil {
						t.Errorf("the WAL started over, and has %d pages, %d of them copied, %v", total, copied, err)
					}
				}
				return total, copied, err
			}
			p.sync.Store(int64(2 * shortSync)) // a disk for which writers wait
			keepCheckpointed(t, p.SQLitePool, 50)
			p.next(t, 1) // the first one is beside the commits
			modes, pages := p.next(t, 3)
			for i, mode := range modes {
				if mode != "RESTART" || pages[i] < limit {
					t.Errorf("checkpoint %d was %s at %d pages", i+1, mode, pages[i])
				}
			}
			if !started {
				t.Error("the WAL didn't start over in time")
			}
		})
	}
}
