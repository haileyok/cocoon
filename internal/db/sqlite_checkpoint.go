package db

import (
	"context"
	"math"
	"time"
)

// CheckpointPages is how many pages the WAL may hold that are not in the
// database file yet before KeepCheckpointed copies them. Fewer would copy the
// pages that nearly every write changes more often.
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
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-p.turn.ended:
		}
		total, copied, err := p.checkpoint(ctx, "NOOP")
		if total-copied >= pages {
			// More is written meanwhile, but each pass leaves less. When one
			// leaves nothing, the next writer starts the WAL over. PASSIVE
			// tells how long the WAL was when it began, so look again after it.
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

// checkpoint returns how many pages are in the WAL since it was last started
// over, and how many of them are in the database file too. NOOP copies none.
func (p *SQLitePool) checkpoint(ctx context.Context, mode string) (total, copied int, err error) {
	var busy int
	err = p.DB.QueryRowContext(ctx, "PRAGMA wal_checkpoint("+mode+")").Scan(&busy, &total, &copied)
	return total, copied, err
}
