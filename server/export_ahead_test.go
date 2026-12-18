package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/yield"
)

// pretendDisk says for each thread's reads that n pages of them came from the disk,
// whatever they were, until the test ends. The number can be changed later.
func pretendDisk(t *testing.T, n int64) *atomic.Int64 {
	t.Helper()
	var pages, sum atomic.Int64
	pages.Store(n)
	real := threadDiskReads
	threadDiskReads = func() int64 { return sum.Add(8 * pages.Load()) }
	t.Cleanup(func() { threadDiskReads = real })
	return &pages
}

// scatteredRepo adds n blocks to an account's repo whose revs have nothing to do with
// where they lie, beside another account's. A third of them have one rev, as after an
// import. It returns the rowids in the order of an export.
func scatteredRepo(t *testing.T, s *Server, did string, n int) []int64 {
	t.Helper()
	rng := rand.New(rand.NewPCG(1, 2))
	if err := s.db.Transaction(t.Context(), func(tx *db.DB) error {
		for i := range n {
			rev := fmt.Sprintf("3l3qo2vut%04d", rng.IntN(max(1, n/3)))
			if i%3 == 0 {
				rev = "3l3qo2vut0500"
			}
			for _, owner := range []string{did, "did:plc:other"} {
				if err := tx.Exec(t.Context(), "INSERT INTO blocks (did, cid, rev, value) VALUES (?, ?, ?, ?)", nil,
					owner, fmt.Appendf(nil, "\x01\x55\x12\x20%032d", i), rev, fmt.Appendf(nil, "block %d", i)).Error; err != nil {
					return err
				}
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var ids []int64
	if err := s.db.Raw(t.Context(), "SELECT rowid FROM blocks WHERE did = ? ORDER BY rev DESC, rowid", nil, did).Scan(&ids).Error; err != nil {
		t.Fatal(err)
	}
	return ids
}

// watchReads notes every row that is read ahead.
func watchReads(s *Server) *readsSeen {
	r := &readsSeen{times: map[int64]int{}}
	s.exportReads.reading = r.add
	return r
}

type readsSeen struct {
	mu    sync.Mutex
	times map[int64]int
}

func (r *readsSeen) add(ids []int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, id := range ids {
		r.times[id]++
	}
}

func (r *readsSeen) has(ids ...int64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return !slices.ContainsFunc(ids, func(id int64) bool { return r.times[id] == 0 })
}

// are checks that exactly these rows were read ahead, each once.
func (r *readsSeen) are(t *testing.T, want []int64) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	missing, again := 0, 0
	for _, id := range want {
		switch r.times[id] {
		case 0:
			missing++
		case 1:
		default:
			again++
		}
	}
	if len(r.times) != len(want) || missing > 0 || again > 0 {
		t.Errorf("%d rows were read ahead, want %d: %d are missing, %d were read again", len(r.times), len(want), missing, again)
	}
}

// eachBlock calls row for each block that a CAR gets, with how many came before it.
type eachBlock struct {
	w     io.Writer
	calls int
	row   func(i int) error
}

func (e *eachBlock) Write(p []byte) (int, error) {
	// The header is one write, and each block three.
	if e.calls++; (e.calls-2)%3 == 0 {
		if err := e.row((e.calls - 2) / 3); err != nil {
			return 0, err
		}
	}
	return e.w.Write(p)
}

func waitFor(t *testing.T, what string, ok func() bool) bool {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(50 * time.Microsecond) {
		if time.Now().After(deadline) {
			t.Error("waited too long for " + what)
			return false
		}
	}
	return true
}

func exportServer(t *testing.T, n int) (*Server, string, []int64) {
	t.Helper()
	s, acct, _ := getRepoRaceServer(t)
	return s, acct.Did, scatteredRepo(t, s, acct.Did, n)
}

// An export that finds its blocks on the disk has the next ones read before it comes to
// them, in its own order, and no further than three windows ahead. It sends the same as
// one that finds them in memory.
func TestColdExportReadsAhead(t *testing.T) {
	s, did, rows := exportServer(t, 6000)
	seen := watchReads(s)
	pages := pretendDisk(t, 0)
	var warm, cold bytes.Buffer
	if err := s.writeRepoCAR(t.Context(), &warm, did, ""); err != nil {
		t.Fatal(err)
	}
	seen.are(t, nil)

	pages.Store(1)
	if err := s.writeRepoCAR(t.Context(), &eachBlock{w: &cold, row: func(i int) error {
		// The head comes first and once, so a block has at most one place more here.
		if i > exportFirstLook && i < len(rows) && !waitFor(t, "a block to be read ahead", func() bool { return seen.has(rows[i]) }) {
			return errors.New("not read ahead")
		}
		if i == exportFirstLook+2 {
			ahead := rows[exportFirstLook : exportFirstLook+3*exportWindow]
			waitFor(t, "three windows", func() bool { return seen.has(ahead...) })
			time.Sleep(20 * time.Millisecond)
			seen.are(t, ahead)
		}
		return nil
	}}, did, ""); err != nil {
		t.Fatal(err)
	}
	seen.are(t, rows[exportFirstLook:])
	if !bytes.Equal(warm.Bytes(), cold.Bytes()) {
		t.Error("the CAR is another one than without reading ahead")
	}
	if s.exportReads.busy != 0 || len(s.exportReads.waiting) != 0 {
		t.Errorf("%d turns are left, %d wait", s.exportReads.busy, len(s.exportReads.waiting))
	}
}

// With since only the newer blocks are read ahead, whether they are more than a window
// or less.
func TestColdExportReadsAheadSince(t *testing.T) {
	s, did, rows := exportServer(t, 3000)
	pretendDisk(t, 1)
	for since, more := range map[string]bool{"3l3qo2vut0500": true, "3l3qo2vut0800": false} {
		var newer int
		if err := s.db.Raw(t.Context(), "SELECT COUNT(*) FROM blocks WHERE did = ? AND rev > ?", nil, did, since).Scan(&newer).Error; err != nil {
			t.Fatal(err)
		}
		if newer < 2*exportLook || newer > len(rows)/2 || newer > exportFirstLook+exportWindow != more {
			t.Fatalf("%d of %d blocks are newer", newer, len(rows))
		}
		seen := watchReads(s)
		if err := s.writeRepoCAR(t.Context(), &eachBlock{w: io.Discard, row: func(i int) error {
			if i > exportFirstLook && i < newer {
				waitFor(t, "a block to be read ahead", func() bool { return seen.has(rows[i]) })
			}
			return nil
		}}, did, since); err != nil {
			t.Fatal(err)
		}
		seen.are(t, rows[exportFirstLook:newer])
	}
}

// When the client leaves, the export ends at once, and nothing goes on reading for it.
func TestExportStopsReadingAhead(t *testing.T) {
	s, did, _ := exportServer(t, 6000)
	var reads atomic.Int64
	s.exportReads.reading = func([]int64) {
		reads.Add(1)
		time.Sleep(20 * time.Millisecond)
	}
	pretendDisk(t, 1)
	gone := errors.New("the client has gone")
	left := make(chan error, 1)
	go func() {
		left <- s.writeRepoCAR(t.Context(), &eachBlock{w: io.Discard, row: func(i int) error {
			if i > exportFirstLook && reads.Load() > 0 {
				return gone
			}
			return nil
		}}, did, "")
	}()
	select {
	case err := <-left:
		if !errors.Is(err, gone) {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the export doesn't end")
	}
	s.exportReads.mu.Lock()
	busy, waiting, before := s.exportReads.busy, len(s.exportReads.waiting), reads.Load()
	s.exportReads.mu.Unlock()
	if busy != 0 || waiting != 0 {
		t.Errorf("%d still read after the export, %d wait", busy, waiting)
	}
	time.Sleep(50 * time.Millisecond)
	if after := reads.Load(); after != before {
		t.Errorf("%d reads began after the export", after-before)
	}
}

// Once the blocks ahead are in memory nothing more is read ahead, and when the export
// meets the disk again it goes on from there.
func TestExportReadsAheadOnlyWhatIsCold(t *testing.T) {
	s, did, rows := exportServer(t, 6000)
	seen := watchReads(s)
	pages := pretendDisk(t, 1)
	s.exportReads.reading = func(ids []int64) {
		pages.Store(0)
		seen.add(ids)
	}
	const again = 4000
	if err := s.writeRepoCAR(t.Context(), &eachBlock{w: io.Discard, row: func(i int) error {
		switch i {
		case exportFirstLook + 2:
			waitFor(t, "the first window", func() bool {
				s.exportReads.mu.Lock()
				defer s.exportReads.mu.Unlock()
				return s.exportReads.busy == 0 && seen.has(rows[exportFirstLook:exportFirstLook+exportWindow]...)
			})
			time.Sleep(50 * time.Millisecond) // and that it notices
		case again:
			seen.are(t, rows[exportFirstLook:exportFirstLook+exportWindow])
			seen.mu.Lock()
			clear(seen.times)
			seen.mu.Unlock()
			pages.Store(1)
		case again + 2*exportLook:
			waitFor(t, "the next window", func() bool { return seen.has(rows[i]) })
		}
		return nil
	}}, did, ""); err != nil {
		t.Fatal(err)
	}
	first := slices.IndexFunc(rows, func(id int64) bool { return seen.times[id] > 0 })
	if first < again || first > again+2*exportLook {
		t.Fatalf("it went on with block %d, want the first look after %d", first, again)
	}
	seen.are(t, rows[first:first+exportWindow])
}

// A disk that does one thing at a time gives nothing sooner when it's asked for more.
func TestExportOnSlowDiskReadsNothingAhead(t *testing.T) {
	s, did, _ := exportServer(t, 3000)
	seen := watchReads(s)
	pretendDisk(t, 1)
	s.exportReads.saw(1, time.Second)
	if err := s.writeRepoCAR(t.Context(), io.Discard, did, ""); err != nil {
		t.Fatal(err)
	}
	seen.are(t, nil)
}

// It ends when the disk becomes slow meanwhile.
func TestExportStopsWhenTheDiskSlowsDown(t *testing.T) {
	s, did, rows := exportServer(t, 6000)
	seen := watchReads(s)
	pretendDisk(t, 1)
	s.exportReads.reading = func(ids []int64) {
		seen.add(ids)
		s.exportReads.saw(1, 100*time.Second)
	}
	enough := errors.New("enough")
	if err := s.writeRepoCAR(t.Context(), &eachBlock{w: io.Discard, row: func(i int) error {
		if i < exportFirstLook+2 {
			return nil
		}
		waitFor(t, "the first window", func() bool { return seen.has(rows[exportFirstLook : exportFirstLook+exportWindow]...) })
		time.Sleep(50 * time.Millisecond)
		return enough
	}}, did, ""); !errors.Is(err, enough) {
		t.Fatal(err)
	}
	seen.are(t, rows[exportFirstLook:exportFirstLook+exportWindow])
}

// Reading ahead reads all of each block, also what is on overflow pages.
func TestExportAheadReadsWholeBlocks(t *testing.T) {
	read := func() (n int64) { // so far by this thread, whether from the disk or not
		b, err := os.ReadFile("/proc/thread-self/io")
		if err != nil {
			t.Skip(err)
		}
		if _, err := fmt.Sscanf(string(b), "rchar: %d", &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	s, did, _ := exportServer(t, 0)
	fillRepo(t, s, did, 3) // 100 KB each
	var ids []int64
	if err := s.db.Raw(t.Context(), "SELECT rowid FROM blocks WHERE did = ? AND rev = '2222222222222'", nil, did).Scan(&ids).Error; err != nil || len(ids) != 3 {
		t.Fatal(ids, err)
	}
	a := newExportAhead(t.Context(), s, did, "")
	defer a.stop()
	a.list() // opens the connection
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := s.exportReads.take(t.Context()); err != nil {
		t.Fatal(err)
	}
	before := read()
	a.readRows(ids)
	if got := read() - before; got < 300<<10 || got > 400<<10 {
		t.Errorf("%d bytes were read for 3 blocks of 100 KB", got)
	}
}

// How long an export takes to read says how fast the disk is, but not while it waits for
// pages that are being read ahead, and not how long its client takes.
func TestExportTellsHowFastTheDiskIs(t *testing.T) {
	s, did, _ := exportServer(t, 300)
	seen := watchReads(s)
	pages := pretendDisk(t, 0)
	a := newExportAhead(t.Context(), s, did, "")
	defer a.stop()
	// The rest of a stretch and the rows that the export looks at after it.
	rows := func(reading, sending time.Duration) {
		for first := true; first || a.rows%exportLook != 0; first = false {
			looking := a.looking
			a.step(func() bool {
				if looking {
					time.Sleep(reading)
				}
				return true
			})
			if looking {
				time.Sleep(sending)
			}
		}
	}
	rows(0, 0)
	pages.Store(1)
	a.running.Store(true)
	rows(5*time.Millisecond, 0)
	if s.exportReads.page != 0 {
		t.Errorf("%.3f s a page while something read ahead", s.exportReads.page)
	}
	a.running.Store(false)
	pages.Store(exportLookRows)
	rows(5*time.Millisecond, 20*time.Millisecond)
	if page := s.exportReads.page; page < .005 || page > .015 || s.exportReads.any() || a.running.Load() {
		t.Errorf("%.3f s a page, want five milliseconds and nothing read ahead", page)
	}
	seen.are(t, nil)
}

// An export lets others go on, also if it finds everything in memory. With one processor
// for two of them, others would wait for 20 ms at a time.
func TestExportsLetOthersGoOn(t *testing.T) {
	s, did, _ := exportServer(t, 3000)
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	ctx, cancel := context.WithCancel(t.Context())
	var exports sync.WaitGroup
	for range 2 {
		exports.Go(func() {
			for ctx.Err() == nil {
				if err := s.writeRepoCAR(ctx, io.Discard, did, ""); err != nil && ctx.Err() == nil {
					t.Error(err)
				}
			}
		})
	}
	var waits []time.Duration
	for range 100 {
		start := time.Now()
		time.Sleep(time.Millisecond)
		waits = append(waits, time.Since(start)-time.Millisecond)
	}
	cancel()
	exports.Wait()
	slices.Sort(waits)
	if p50 := waits[len(waits)/2]; p50 > 3*time.Millisecond {
		t.Errorf("others waited for %s, half of them longer", p50)
	}
}

// The goroutine of an export, which goes on with the connection's next request, isn't bound
// to a thread afterwards.
func TestExportGivesItsThreadBack(t *testing.T) {
	s, did, _ := exportServer(t, 0)
	kept := func() bool {
		stack := make([]byte, 100)
		return bytes.Contains(stack[:runtime.Stack(stack, false)], []byte("locked to thread"))
	}
	looked := 0
	for rows := range 3 * exportLook {
		a := newExportAhead(t.Context(), s, did, "")
		for range rows {
			a.step(func() bool { return true })
		}
		if kept() {
			looked++
		}
		a.stop()
		if kept() {
			t.Fatalf("it's kept after %d rows", rows)
		}
		if n := yield.Working(); n != 0 {
			t.Fatalf("%d still work after %d rows", n, rows)
		}
	}
	if want := exportFirstLook + 3*exportLookRows; looked != want {
		t.Errorf("an export stays on its thread for %d rows, want %d", looked, want)
	}
}

// All exports together read no more than readLimitMost parts ahead at once, and those of
// clients that have gone end.
func TestExportsShareTheirReads(t *testing.T) {
	s, did, _ := exportServer(t, 3000)
	pretendDisk(t, 1)
	var busy, most, all atomic.Int64
	hold := make(chan struct{})
	s.exportReads.reading = func([]int64) {
		n := busy.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		all.Add(1)
		<-hold
		busy.Add(-1)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var exports sync.WaitGroup
	for range 4 {
		exports.Go(func() {
			err := s.writeRepoCAR(ctx, &eachBlock{w: io.Discard, row: func(i int) error {
				if i == 2*exportLook {
					<-ctx.Done()
				}
				return ctx.Err()
			}}, did, "")
			if !errors.Is(err, context.Canceled) {
				t.Errorf("got %v", err)
			}
		})
	}
	waitFor(t, "all turns", func() bool { return busy.Load() == readLimitMost })
	time.Sleep(20 * time.Millisecond)
	cancel()
	close(hold)
	exports.Wait()
	if n := most.Load(); n != readLimitMost {
		t.Errorf("%d parts were read at once, want %d", n, readLimitMost)
	}
	if n := all.Load(); n > 2*readLimitMost {
		t.Errorf("%d parts were read for clients that had gone", n)
	}
	if s.exportReads.busy != 0 || len(s.exportReads.waiting) != 0 {
		t.Errorf("%d turns are left, %d wait", s.exportReads.busy, len(s.exportReads.waiting))
	}
}

// The slower the disk, the less is asked of it at once, and turns come in order.
func TestReadLimit(t *testing.T) {
	for page, want := range map[time.Duration]int{
		0: 16, 60 * time.Microsecond: 16, time.Millisecond: 7, 3 * time.Millisecond: 1, 5 * time.Millisecond: 0, 8 * time.Millisecond: 0, 40 * time.Millisecond: 0,
	} {
		var l readLimit
		l.saw(2, 2*page)
		if l.any() != (want > 0) || want > 0 && l.most() != want {
			t.Errorf("%d at %s a page, want %d", l.most(), page, want)
		}
	}
	// One slow read doesn't make a slow disk, and a slow one can become fast again.
	var disk readLimit
	for _, reads := range []struct {
		n    int
		page time.Duration
		any  bool
	}{{1, 60 * time.Microsecond, true}, {1, 40 * time.Millisecond, true}, {100, 8 * time.Millisecond, false}, {100, 60 * time.Microsecond, true}} {
		for range reads.n {
			disk.saw(1, reads.page)
		}
		if disk.any() != reads.any {
			t.Errorf("after %d reads of %s: %d", reads.n, reads.page, disk.most())
		}
	}

	var l readLimit
	waiting := func(n int) func() bool {
		return func() bool {
			l.mu.Lock()
			defer l.mu.Unlock()
			return len(l.waiting) == n
		}
	}
	l.saw(1, 3*time.Millisecond) // one at a time
	if err := l.take(t.Context()); err != nil {
		t.Fatal(err)
	}
	var order []int // no lock: it's one at a time
	var done sync.WaitGroup
	gone, leave := context.WithCancel(t.Context())
	for i := range 4 {
		ctx := t.Context()
		if i == 1 {
			ctx = gone
		}
		done.Go(func() {
			if l.take(ctx) == nil {
				order = append(order, i)
				l.give(0, time.Hour) // says nothing about the disk
			}
		})
		waitFor(t, "a place in the queue", waiting(i+1))
	}
	leave()
	waitFor(t, "the one that left", waiting(3))
	l.give(1, 3*time.Millisecond)
	done.Wait()
	if !slices.Equal(order, []int{0, 2, 3}) || l.busy != 0 {
		t.Errorf("turns in the order %v, %d left", order, l.busy)
	}
	if err := l.take(gone); err == nil || l.busy != 0 {
		t.Error("a turn for somebody who has gone")
	}
}
