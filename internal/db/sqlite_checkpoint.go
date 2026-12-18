package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"math"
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
const longestStop = 1900 * time.Millisecond

// shortRead is how long writers may wait for open reads on top of that.
const shortRead = 20 * time.Millisecond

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
	p.synced = 0 // what others copied since the last time isn't known
	p.brake.start()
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
		if total >= pages {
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
				before := copied
				if end && !shrinks && unsynced < 2*p.brake.newest.pages && p.brake.takes(unsynced) < longestStop {
					err = p.lastPass(ctx, conn, total, copied)
				} else {
					sync := end || unsynced >= p.longWAL/2 || p.brake.newest.pages == 0
					err = p.pass(ctx, p.DB, "PASSIVE", total, copied, sync)
				}
				if err == nil {
					total, copied, err = p.look(ctx)
					stuck = copied == before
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
func (p *SQLitePool) pass(ctx context.Context, conn rowQuerier, mode string, total, copied int, sync bool) error {
	p.brake.copies(total, copied)
	start, reached, pages, synced := time.Now(), copied, 0, false
	defer func() { p.brake.copied(reached, pages, time.Since(start), synced) }()
	_, now, err := p.copyWAL(ctx, conn, mode)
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

// lastPass is pass without writers, so that the WAL can start over. RESTART also
// waits for reads that began before the last page was copied: while one is open,
// the next writer can't start it over. conn has to give up on them soon.
func (p *SQLitePool) lastPass(ctx context.Context, conn rowQuerier, total, copied int) error {
	if err := p.takeTurn(ctx); err == ErrWriteWait {
		return nil
	} else if err != nil {
		return err
	}
	defer p.end()
	defer func(start time.Time) { p.brake.held.Add(int64(time.Since(start))) }(time.Now())
	return p.pass(ctx, conn, "RESTART", total, copied, true)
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
// then, perhaps only those of the caller.
func (p *SQLitePool) WaitForCheckpoint(ctx context.Context, pages int) error {
	for p.kept.Load() {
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
