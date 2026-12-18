package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"
)

// CheckpointPages is how many pages the WAL may have before KeepCheckpointed
// copies it. Fewer would copy the pages that nearly every write changes more
// often.
const CheckpointPages = 2500

// checkpointPause is the least time between two looks at the WAL.
const checkpointPause = 50 * time.Millisecond

// longestStop is how long writers may have to wait for the checkpoint that ends a
// long WAL, as estimated; it may take a twentieth longer. An SSD is done much sooner.
// On a spinning disk one such stop is better than having to write slowly for a while
// before a shorter one: fewer writers wait, and for less time.
//
// If it still isn't done after a third more, or if nothing was estimated, they go on
// beside it. Else they would give up after maxWriteWait: a spinning disk can need half a
// minute for 10,000 pages of the WAL when many accounts write.
const longestStop = 1900 * time.Millisecond

// shortRead is how long writers may wait for open reads on top of that.
const shortRead = 20 * time.Millisecond

// These are for synchronous=FULL, where every commit waits for the disk, and are about
// how long it takes to copy as many pages as a commit would let the WAL have. A disk that
// does that in less than besideFrom while writers wait does it beside their commits from
// then on. If all the checkpoints that copy so many need more than besideUntil together,
// writers wait again: then commits and checkpoints are in each other's way. In between
// nothing changes, and it takes besideAfter times in a row: any disk is slow for a moment
// now and then. A disk that turned out too slow once has to do it four times as often.
//
// The first limit alone doesn't tell a spinning disk. When few accounts write, 10,000
// pages of the WAL are few different ones of the database, and a simulated one copied
// them in 350 ms. Beside the commits it went back and forth between the two files, needed
// 12 s, and stored a third as much. But there each commit waits until the platter has
// turned, for 8 ms. A cheap SSD needs 3. So three in four commits have to be shorter than
// shortSync too: more than on a disk that is mostly idle, where the platter needs half a
// turn on average. That SSD needs up to 2 s beside the commits.
//
// slowFor is how many times a disk that needed far longer than longestStop does it beside
// the commits before writers wait for it again. By then fewer accounts may write. The
// first time it does too, as nothing is known about it yet.
//
// shortSync is without the time for a commit's data, as many changes stored at once can have
// hundreds of pages: pageTime for each. The SSDs need about that, a spinning disk twice
// as long. A fast one may need less, so commits of more than maxPages don't count.
const (
	besideFrom  = 700 * time.Millisecond
	besideUntil = 4 * time.Second
	besideAfter = 3
	slowFor     = 10
	shortSync   = 5 * time.Millisecond
	pageTime    = 20 * time.Microsecond
	maxPages    = 600
)

// brakeReport is how long KeepCheckpointed waits before it reports again that
// writers have to wait for the disk.
const brakeReport = time.Minute

// KeepCheckpointed copies the WAL into the database file in the background,
// until ctx ends or an error stops it. Otherwise SQLite does that in the commit
// that takes the WAL over its limit (wal_autocheckpoint), and every writer
// waits for it, and for the disk to have it all.
//
// The checkpoints are PASSIVE: they wait for nobody and nobody waits for them.
// But they can't finish while writers leave no gap, and they can't copy what is
// newer than the oldest open read. So writers that are faster than the disk have to
// wait for it once the WAL is long (see walBrake), and for the checkpoint that
// copies the rest. From then on commits don't copy anything, unless this has stopped
// (see autocheckpoint).
//
// With synchronous=FULL each commit has the disk write its part of the WAL. A disk that
// does one thing at a time makes them wait for a checkpoint then. So there this lets
// the WAL grow to where a commit would copy it, and copies all of it while writers
// wait: until it knows that the disk is fast (see besideFrom), or that it is so slow that
// this takes too long (see longestStop). Then they only wait for the rest. Commits never
// do it.
//
// If the disk doesn't answer at all, this waits for it without an error, and nobody
// copies the WAL. A commit that tried would wait just as long.
func (p *SQLitePool) KeepCheckpointed(ctx context.Context, pages int) error {
	if p.syncFile == nil {
		sync, err := openForSync(ctx, p.DB)
		if err != nil {
			return err
		}
		p.syncFile = sync
	}
	conn, err := p.DB.Conn(ctx)
	if err != nil {
		return err
	}
	defer func() { // no one else should get so impatient a connection
		_ = conn.Raw(func(any) error { return driver.ErrBadConn })
		_ = conn.Close()
	}()
	if _, err := conn.ExecContext(ctx, fmt.Sprintf("PRAGMA busy_timeout=%d", shortRead.Milliseconds())); err != nil {
		return err
	}
	if p.commitPages.Load() == 0 { // else it has run before, and conn may have a 0 from then
		var pages int64
		if err := conn.QueryRowContext(ctx, "PRAGMA wal_autocheckpoint").Scan(&pages); err != nil {
			return err
		}
		p.commitPages.Store(pages)
	}
	var synchronous int
	if err := conn.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&synchronous); err != nil {
		return err
	}
	p.full.Store(synchronous >= 2)
	beside := newBesideCommits(synchronous >= 2, int(p.commitPages.Load()), &p.commits)
	beside.until = p.besideUntil
	p.beside = beside
	p.synced = 0 // what others copied since the last time isn't known
	p.brake.start()
	least := pages
	if !beside.on {
		least = max(pages, beside.pages)
	}
	p.least.Store(int64(least))
	p.kept.Store(true)
	defer func() {
		p.kept.Store(false)
		p.brake.stop()
	}()
	var reported time.Time
	stuck := false
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-p.wrote:
		}
		total, copied, err := p.look(ctx)
		if total >= pages && (beside.on || total >= beside.pages) {
			// When a pass leaves nothing, the next writer starts the WAL over.
			// More is written meanwhile, but usually each leaves less. Between
			// writers that leave no gap as long as the disk needs, none comes to
			// the end. So once the WAL is long, they wait for the last one, when
			// the disk has enough of it already. Few writers leave such gaps: then
			// each pass leaves less than half of the one before, and that isn't
			// needed.
			//
			// Only a read that stays open keeps a pass from copying anything. Then
			// go on with the next write, and don't let writers wait.
			for left := math.MaxInt; err == nil && total > copied; {
				if copied < p.synced {
					p.synced = 0 // the WAL started over
				}
				end := total >= p.longWAL && !stuck
				unsynced := total - p.synced
				if total-copied >= left && !end {
					break
				}
				shrinks := total-copied < left/2 && !p.brake.on.Load()
				left = total - copied
				was, before := total, copied
				if end && !shrinks && unsynced < 2*p.brake.newest.pages && p.brake.takes(unsynced) < p.longestStop {
					err = p.lastPass(ctx, conn, total, copied)
				} else if !beside.on && !stuck && unsynced <= 2*beside.pages &&
					(beside.slow == 0 || p.brake.takes(unsynced) < p.longestStop) {
					err = p.lastPass(ctx, conn, total, copied)
				} else {
					sync := end || !beside.on || unsynced >= p.longWAL/2 || p.brake.newest.pages == 0
					err = p.pass(ctx, p.DB, total, copied, sync)
				}
				if err == nil {
					total, copied, err = p.look(ctx)
					// If the WAL started over, all of it was copied. SQLite says 0 of
					// 0 pages then, until the first commit.
					over := total < was
					if stuck = copied == before && !over; over {
						break
					}
				}
			}
		}
		if ctx.Err() != nil {
			return nil
		} else if err != nil {
			return err
		}
		if p.HeldUp != nil && time.Since(reported) >= brakeReport {
			if held := time.Duration(p.brake.held.Load()); held >= time.Second {
				reported = time.Now()
				p.brake.held.Add(-int64(held))
				p.HeldUp(held, total, copied)
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(checkpointPause):
		}
	}
}

// pass copies what is in the WAL: total pages, of which copied are already in the
// database file.
//
// SQLite has the disk write them only if nothing was added meanwhile. Under
// constant load that never happens, and the commit that has to copy the WAL in
// the end would wait for everything that was copied before it. With sync the disk
// writes it here, where no writer waits for it. That is for a long WAL, once before,
// and for the first one, to know how fast the disk is: with every pass it would write
// the pages that nearly every write changes again.
func (p *SQLitePool) pass(ctx context.Context, conn rowQuerier, total, copied int, sync bool) error {
	p.brake.copies(total, copied)
	start, reached, pages, synced := time.Now(), copied, 0, false
	defer func() {
		took := time.Since(start)
		p.brake.copied(reached, pages, took, synced)
		if p.beside != nil {
			p.beside.see(reached-copied, took)
		}
	}()
	_, now, err := p.copyWAL(ctx, conn, "PASSIVE")
	if err != nil {
		return err
	}
	if now < copied { // the WAL started over before this
		p.synced, copied = 0, 0
	}
	if reached = now; now == p.synced {
		return nil
	}
	if now-copied >= (now-p.synced)/8 { // else it's the older ones that take time
		pages = now - copied
	}
	if total, _, err = p.checkpoint(ctx, "NOOP"); err != nil {
		return err
	}
	if total > now && p.syncFile != nil {
		if !sync {
			return nil
		}
		if err := p.syncFile(); err != nil {
			return err
		}
	}
	p.synced, synced = now, true
	return nil
}

// lastPass is pass without writers, so that the WAL can start over. If that takes far
// longer than longestStop, they go on beside it: only their turn kept them from that, as
// a PASSIVE checkpoint doesn't take SQLite's write lock.
//
// RESTART does, so it comes when nothing is left to copy. It waits for reads that began
// before the last page was copied: while one is open, the next writer can't start the WAL
// over. conn has to give up on them soon.
func (p *SQLitePool) lastPass(ctx context.Context, conn rowQuerier, total, copied int) error {
	if err := p.takeTurn(ctx); err == ErrWriteWait {
		return nil
	} else if err != nil {
		return err
	}
	start := time.Now()
	var once sync.Once
	end := func() {
		once.Do(func() {
			if total >= p.longWAL {
				p.brake.held.Add(int64(time.Since(start)))
			}
			p.end()
		})
	}
	defer end()
	late := make(chan struct{})
	limit := time.AfterFunc(p.longestStop*4/3, func() { end(); close(late) })
	defer limit.Stop()

	err := p.pass(ctx, conn, total, copied, true)
	for tries := time.Now(); err == nil; {
		select {
		case <-late:
			p.beside.slow = slowFor
			return nil
		default:
		}
		all, now, err := p.checkpoint(ctx, "NOOP")
		if err != nil {
			return err
		} else if all == now {
			p.synced = now
			_, _, err = p.copyWAL(ctx, conn, "RESTART")
			return err
		} else if time.Since(tries) > shortRead {
			return nil
		}
		time.Sleep(time.Millisecond)
		if _, _, err := p.copyWAL(ctx, conn, "PASSIVE"); err != nil {
			return err
		}
	}
	return err
}

// besideCommits says if checkpoints run beside the commits, or while they wait.
type besideCommits struct {
	on      bool
	fixed   bool // on stays as it is
	pages   int  // if it's off: from which length of the WAL on they wait for one
	slow    int  // if it's off: how many times they still don't, as that takes too long
	until   time.Duration
	commits *commitTimes

	copied  int // by checkpoints since the last judgement
	took    time.Duration
	against int // how many judgements in a row spoke for the other way
	after   int // how many have to, if it's off
}

// newBesideCommits is for a pool with synchronous=FULL or not, whose commits copy the
// WAL at pages where KeepCheckpointed doesn't run, or never if that is 0.
func newBesideCommits(full bool, pages int, commits *commitTimes) *besideCommits {
	always := !full || pages == 0
	commits.wanted.Store(!always)
	return &besideCommits{on: always, fixed: always, pages: pages, until: besideUntil, commits: commits, after: besideAfter, slow: 1}
}

// see takes note of a checkpoint, and judges once b.pages are copied. A single small
// one says little: it mostly waits for its sync, or leaves that to a later one.
func (b *besideCommits) see(copied int, took time.Duration) {
	if b.fixed || copied <= 0 { // a read can keep it from copying anything
		return
	}
	b.copied += copied
	b.took += took
	if b.slow > 0 && copied >= b.pages {
		b.slow--
	}
	if b.copied < b.pages {
		return
	}
	takes := b.took * time.Duration(b.pages) / time.Duration(b.copied)
	b.copied, b.took = 0, 0
	short, known := b.commits.short()
	switch {
	case b.on && takes > b.until, !b.on && takes < besideFrom && short:
		b.against++
	case b.on, known, takes >= besideFrom:
		b.against = 0
	}
	switch {
	case b.on && b.against == besideAfter:
		b.on, b.against = false, 0
		b.after = min(4*b.after, 1000) // it was wrong, so don't try again soon
	case !b.on && b.against == b.after:
		b.on, b.against = true, 0
	}
	b.commits.wanted.Store(!b.on)
}

// commitTimes counts commits, and those that took longer than shortSync and pageTime
// allow.
type commitTimes struct {
	wanted    atomic.Bool // besideCommits needs them
	all, long atomic.Int64
	total     int // the length of the WAL after the last one, for whoever has the turn
}

func (c *commitTimes) add(took time.Duration, pages int) {
	if pages > maxPages {
		return
	}
	c.all.Add(1)
	if took > shortSync+time.Duration(pages)*pageTime {
		c.long.Add(1)
	}
}

// short tells if three in four commits since the last call were short, if there were any.
func (c *commitTimes) short() (short, known bool) {
	all, long := c.all.Swap(0), c.long.Swap(0)
	return all > 0 && long*4 <= all, all > 0
}

// timed adds a commit to p.commits. The caller made it and still has the turn.
func (p *SQLitePool) timed(took time.Duration) {
	if !p.commits.wanted.Load() {
		return
	}
	ctx := context.Background() // it's stored, whatever became of the request
	total, _, err := checkpoint(ctx, p.writeDB(ctx), "NOOP")
	if err != nil {
		return
	}
	pages := total - p.commits.total
	if pages < 0 { // the WAL started over
		pages = total
	}
	p.commits.total = total
	p.commits.add(took, pages)
}

// look is checkpoint with NOOP, and tells the brake.
func (p *SQLitePool) look(ctx context.Context) (total, copied int, err error) {
	if total, copied, err = p.checkpoint(ctx, "NOOP"); err == nil {
		p.brake.saw(total, p.longWAL)
	}
	return total, copied, err
}

// WaitForCheckpoint returns once the WAL has fewer than pages pages, or the next
// writer starts it over. Who writes much in many transactions calls it before each:
// a slow disk can take minutes to copy the WAL, and from LongWALPages on every
// writer has to wait for that.
//
// It doesn't wait while KeepCheckpointed doesn't run: only commits copy the WAL
// then, perhaps only those of the caller. Nor does it wait for a WAL that
// KeepCheckpointed finds too short to copy. The caller must not have a read open:
// what was written since can't be copied until that ends.
func (p *SQLitePool) WaitForCheckpoint(ctx context.Context, pages int) error {
	for p.kept.Load() {
		pages = max(pages, int(p.least.Load()))
		total, copied, err := p.checkpoint(ctx, "NOOP")
		if err != nil || total < pages || copied == total {
			return err
		}
		p.wake() // KeepCheckpointed may have left some pages for the next writer
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(checkpointPause):
		}
	}
	return nil
}

// checkpoint returns how many pages are in the WAL since it was last started
// over, and how many of them are in the database file too. NOOP copies none.
func (p *SQLitePool) checkpoint(ctx context.Context, mode string) (total, copied int, err error) {
	return checkpoint(ctx, p.DB, mode)
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func checkpoint(ctx context.Context, conn rowQuerier, mode string) (total, copied int, err error) {
	var busy int
	err = conn.QueryRowContext(ctx, "PRAGMA wal_checkpoint("+mode+")").Scan(&busy, &total, &copied)
	return total, copied, err
}

// WALSize returns how many bytes of pages are in the WAL since it was last
// started over, and how many of them are not in the database file yet. The WAL's
// file can be larger: it is reused, and never shrinks.
func (p *SQLitePool) WALSize(ctx context.Context) (size, waiting int64, err error) {
	var pageSize int64
	if err := p.DB.QueryRowContext(ctx, "PRAGMA page_size").Scan(&pageSize); err != nil {
		return 0, 0, err
	}
	total, copied, err := p.checkpoint(ctx, "NOOP")
	return int64(total) * pageSize, int64(total-copied) * pageSize, err
}
