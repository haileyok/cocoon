package server

import (
	"context"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/internal/yield"
)

const (
	// exportWindow is how many blocks are read ahead together, in the order in which
	// they lie in the table: that saves reading a page twice, and a spinning disk long
	// ways. The export has to wait for the first of them, so it isn't more.
	exportWindow = 1024
	// exportPart is how many of them one query reads at most. A small window is read in
	// smaller parts, so that there are some to read at once.
	exportPart    = 16
	exportMinPart = 4
	// exportLook is after how many blocks an export looks whether it had to read the last
	// exportLookRows from the disk. The first time it's sooner: most accounts are small.
	exportLook      = 64
	exportLookRows  = 8
	exportFirstLook = 16
	// exportPiece is how many blocks an export reads at most before it sends them, and
	// before it looks whether it's time to let others go on. 16 take 20 us from memory. From
	// a fast disk it's a millisecond, but waiting for that takes nothing from others.
	exportPiece = 16
)

var (
	// The rows of an account in the order in which an export reads them. In an index the
	// rows with equal values are in the order of the rowid, so neither query sorts. The
	// first one begins, the second goes on after a row.
	exportListFirst = sqliteread.NewQuery("SELECT rowid, rev FROM blocks WHERE did = ? AND rev > ? ORDER BY rev DESC LIMIT ? OFFSET ?")
	exportListNext  = sqliteread.NewQuery("SELECT rowid, rev FROM blocks WHERE did = ? AND rev = ? AND rowid > ?" +
		" UNION ALL SELECT * FROM (SELECT rowid, rev FROM blocks WHERE did = ? AND rev > ? AND rev < ? ORDER BY rev DESC) LIMIT ? OFFSET ?")
	// A comparison reads all of a value; without one SQLite leaves out what doesn't
	// fit on the row's own page.
	exportRead = sqliteread.NewQuery("SELECT max(value = x'') FROM blocks WHERE rowid IN (?" + strings.Repeat(", ?", exportPart-1) + ")")
)

// exportAhead has the disk read the blocks that an export comes to next, several at a
// time. The export reads them by their revs, one after the other. In the table they lie
// in the order in which everybody wrote, so nearly each block of a large account is on a
// page of its own: 58 MB took 225,000 reads and 15 seconds.
//
// Nothing that is read here is used. The export finds the pages in the system's page
// cache, and goes on with its one statement. So whatever fails here, or changes
// meanwhile, makes it slower and nothing else. That is also why these reads don't go
// through readRepo.
type exportAhead struct {
	s          *Server
	ctx        context.Context
	cancel     context.CancelFunc
	did, since string

	// Only the export uses these.
	rows    int64
	work    yield.Work
	looking bool          // it stays on its thread, whose reads are counted
	read    int64         // threadDiskReads before the rows it looks at
	took    time.Duration // reading them

	at      atomic.Int64  // rows that the export has read
	moved   chan struct{} // holds one: at has changed
	running atomic.Bool
	ended   sync.WaitGroup

	// Only run uses these: how many rows it has listed, or skipped as the export had
	// read them, and the last one.
	listed int64
	rev    string
	rowid  int64
}

// newExportAhead is for an export that has step read its rows and calls stop at its end,
// in one goroutine.
func newExportAhead(ctx context.Context, s *Server, did, since string) *exportAhead {
	ctx, cancel := context.WithCancel(ctx)
	a := &exportAhead{s: s, ctx: ctx, cancel: cancel, did: did, since: since, work: yield.Begin(), moved: make(chan struct{}, 1)}
	a.look()
	return a
}

// step calls read, which reads up to most of the export's next rows and returns how many
// there were. It returns false if there were none.
func (a *exportAhead) step(read func(most int) int) bool {
	place := int(a.rows % exportLook)
	if a.looking {
		end := exportLook - place
		if a.rows < exportFirstLook {
			end = exportFirstLook - place
		}
		start := time.Now()
		n := read(min(exportPiece, end))
		a.took += time.Since(start)
		if a.rows += int64(n); n == end {
			a.looked()
		}
		return n > 0
	}
	a.work.Often()
	start := exportLook - exportLookRows // of the next look
	n := read(min(exportPiece, start-place))
	if a.rows += int64(n); place+n == start {
		a.look()
	}
	return n > 0
}

// look begins to count what the next rows read from the disk.
func (a *exportAhead) look() {
	runtime.LockOSThread()
	a.looking, a.read, a.took = true, threadDiskReads(), 0
}

// looked begins to read ahead if the rows since look came from the disk.
func (a *exportAhead) looked() {
	pages := diskPages(a.read, threadDiskReads())
	a.looking = false
	runtime.UnlockOSThread()
	a.at.Store(a.rows)
	select {
	case a.moved <- struct{}{}:
	default:
	}
	// While something reads ahead, the export mostly waits for pages that it doesn't
	// read itself, so its time says nothing about the disk.
	if pages > 0 && !a.running.Load() {
		a.s.exportReads.saw(pages, a.took)
		if a.s.exportReads.any() {
			a.running.Store(true)
			a.ended.Go(a.run)
		}
	}
}

// diskPages is how many pages of 4 KB lie between two values of threadDiskReads.
func diskPages(before, after int64) int64 { return (after - before + 7) / 8 }

// stop returns once nothing reads any more.
func (a *exportAhead) stop() {
	if a.looking {
		runtime.UnlockOSThread()
	}
	a.work.End()
	a.cancel()
	a.ended.Wait()
}

// run reads ahead until the export's blocks end or are in memory already.
func (a *exportAhead) run() {
	defer a.running.Store(false)
	var reads sync.WaitGroup
	defer reads.Wait()
	for window := a.list(); len(window) > 0; {
		slices.Sort(window)
		// The list comes from the disk too, so the next piece of it is read meanwhile.
		next := make(chan []int64, 1)
		go func() { next <- a.list() }()
		var fromDisk atomic.Bool
		size := min(exportPart, max(exportMinPart, len(window)/readLimitMost))
		for part := range slices.Chunk(window, size) {
			if a.s.exportReads.take(a.ctx) != nil {
				break
			}
			reads.Go(func() {
				if a.readRows(part) {
					fromDisk.Store(true)
				}
			})
		}
		window = <-next
		// Most of these reads have ended by now.
		if !fromDisk.Load() || !a.s.exportReads.any() {
			return
		}
		// Two windows ahead of the export and no more, or the pages could be gone before
		// it comes to them.
		for a.listed > a.at.Load()+3*exportWindow {
			select {
			case <-a.moved:
			case <-a.ctx.Done():
				return
			}
		}
	}
}

// list returns the rowids of the next blocks that the export hasn't come to.
func (a *exportAhead) list() []int64 {
	skip := max(0, a.at.Load()-a.listed)
	q, args := exportListFirst, []any{a.did, a.since, exportWindow, skip}
	if a.listed > 0 {
		q, args = exportListNext, []any{a.did, a.rev, a.rowid, a.did, a.since, a.rev, exportWindow, skip}
	}
	rows, err := a.s.db.ReadAhead(a.ctx, q, args...)
	if err != nil || rows == nil {
		return nil
	}
	defer rows.Close()
	ids := make([]int64, 0, rows.Len())
	for rows.Next() {
		a.rowid, a.rev = rows.Int(), rows.String()
		ids = append(ids, a.rowid)
	}
	if len(ids) > 0 {
		a.listed += skip + int64(len(ids))
	}
	return ids
}

// readRows reads up to exportPart rows, in a turn that the caller has taken, and returns
// whether some of it came from the disk.
func (a *exportAhead) readRows(ids []int64) bool {
	args := make([]any, exportPart)
	for i := range args {
		args[i] = ids[min(i, len(ids)-1)]
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if f := a.s.exportReads.reading; f != nil {
		f(ids)
	}
	before, start := threadDiskReads(), time.Now()
	if rows, err := a.s.db.ReadAhead(a.ctx, exportRead, args...); err == nil && rows != nil {
		rows.Close()
	}
	pages := diskPages(before, threadDiskReads())
	a.s.exportReads.give(pages, time.Since(start))
	return pages > 0
}

// readLimit is how much is read ahead from the disk at once, for all exports together.
// Other requests need the disk too: what waits in front of their reads should take no
// more than readLimitTime, even if the disk does one thing at a time. A fast disk is
// asked for readLimitMost pages at once, and a spinning one for none: it wouldn't give
// them any sooner. The zero value is ready.
type readLimit struct {
	mu      sync.Mutex
	busy    int
	waiting []chan struct{} // who came first is the first
	page    float64         // how many seconds the disk took for a page lately

	reading func(ids []int64) // for tests: called with the rows that a turn reads
}

const (
	// With more than 16 at once a large account comes hardly any sooner (0.8 instead of
	// 0.9 s with 32), and the pages of others take twice as long.
	readLimitMost = 16
	readLimitTime = 8 * time.Millisecond
)

// most is how many may read ahead, besides an export itself. mu is held.
func (l *readLimit) most() int {
	if l.page == 0 {
		return readLimitMost
	}
	return int(min(readLimitMost, readLimitTime.Seconds()/l.page-1))
}

// any tells whether it's worth it to read ahead.
func (l *readLimit) any() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.most() > 0
}

// take waits until one more may read. If it returns nil, the caller has to call give.
func (l *readLimit) take(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	if l.busy < max(1, l.most()) {
		l.busy++
		l.mu.Unlock()
		return nil
	}
	turn := make(chan struct{})
	l.waiting = append(l.waiting, turn)
	l.mu.Unlock()
	select {
	case <-turn:
		return nil
	case <-ctx.Done():
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if i := slices.Index(l.waiting, turn); i >= 0 {
		l.waiting = slices.Delete(l.waiting, i, i+1)
	} else {
		l.end() // the turn came just now
	}
	return ctx.Err()
}

// give ends a turn, in which the disk gave so many pages in that time.
func (l *readLimit) give(pages int64, took time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sawLocked(pages, took)
	l.end()
}

// saw notes that the disk took so long for that many pages, one after the other.
func (l *readLimit) saw(pages int64, took time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sawLocked(pages, took)
}

func (l *readLimit) sawLocked(pages int64, took time.Duration) {
	if pages <= 0 {
		return
	}
	page := took.Seconds() / float64(pages)
	if l.page == 0 {
		l.page = page
		return
	}
	l.page += (page - l.page) / 16
}

// end lets the next go on. mu is held.
func (l *readLimit) end() {
	l.busy--
	for len(l.waiting) > 0 && l.busy < max(1, l.most()) {
		l.busy++
		close(l.waiting[0])
		l.waiting = slices.Delete(l.waiting, 0, 1)
	}
}
