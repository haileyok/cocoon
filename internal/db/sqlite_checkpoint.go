package db

import (
	"context"
	"math"
	"time"
)

// CheckpointPages is how many pages the WAL may have before KeepCheckpointed
// copies it. Fewer would copy the pages that nearly every write changes more
// often.
const CheckpointPages = 2500

// checkpointPause is the least time between two looks at the WAL.
const checkpointPause = 50 * time.Millisecond

// KeepCheckpointed copies the WAL into the database file in the background,
// until ctx ends or an error stops it. Otherwise SQLite does that in the commit
// that takes the WAL over its limit (wal_autocheckpoint), and every writer
// waits for it, and for the disk to have it all.
//
// The checkpoints are PASSIVE: they wait for nobody and nobody waits for them.
// But they can't finish while writers leave no gap, and they can't copy what is
// newer than the oldest open read. So the limit has to stay, well above pages.
func (p *SQLitePool) KeepCheckpointed(ctx context.Context, pages int) error {
	p.kept.Store(true)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-p.wrote:
		}
		total, copied, err := p.checkpoint(ctx, "NOOP")
		if total >= pages {
			// When a pass leaves nothing, the next writer starts the WAL over.
			// More is written meanwhile, but usually each leaves less. When one
			// doesn't, as after a read that kept the last pages out, go on with
			// the next write. PASSIVE tells how long the WAL was when it began,
			// so look again after it.
			for left := math.MaxInt; err == nil && total-copied > 0 && total-copied < left; {
				left = total - copied
				if _, _, err = p.checkpoint(ctx, "PASSIVE"); err == nil {
					total, copied, err = p.checkpoint(ctx, "NOOP")
				}
			}
		}
		if ctx.Err() != nil {
			return nil
		} else if err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(checkpointPause):
		}
	}
}

// WaitForCheckpoint returns once the WAL has fewer than pages pages, or the next
// writer starts it over. Who writes much in many transactions calls it before each:
// a slow disk can take minutes to copy the WAL, and once that is over the limit for
// commits, one of them copies all of it while every writer waits.
//
// It doesn't wait where KeepCheckpointed isn't used: only commits copy the WAL
// then, perhaps only those of the caller.
func (p *SQLitePool) WaitForCheckpoint(ctx context.Context, pages int) error {
	if !p.kept.Load() {
		return nil
	}
	for {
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
}

// checkpoint returns how many pages are in the WAL since it was last started
// over, and how many of them are in the database file too. NOOP copies none.
func (p *SQLitePool) checkpoint(ctx context.Context, mode string) (total, copied int, err error) {
	var busy int
	err = p.DB.QueryRowContext(ctx, "PRAGMA wal_checkpoint("+mode+")").Scan(&busy, &total, &copied)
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
