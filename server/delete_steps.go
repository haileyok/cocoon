package server

import (
	"context"
	"time"

	"github.com/haileyok/cocoon/internal/db"
)

// deleteStepTime is about how long one step of deleteInSteps keeps the
// database's writers waiting.
const deleteStepTime = 20 * time.Millisecond

// deleteInSteps calls step, each time in a transaction, until it deletes fewer
// rows than the n it may, and returns how many that were in all.
//
// SQLite has one write lock, and a delete reads the pages of its rows while it
// has it. In memory a thousand rows take a few milliseconds, but old rows are
// rarely in memory, and on a spinning disk each can take many. So n follows
// from how long the step before took; it is never more than limit. Between
// steps the others have as much time as the step took.
//
// All the pages that this changes go to the disk twice, to the WAL and to the
// database file. So between steps it also waits for the disk to catch up: see
// waitForCheckpoint. That can take minutes, and it needs the caller to have no read open.
func deleteInSteps(ctx context.Context, d *db.DB, limit int, step func(tx *db.DB, n int) (int64, error)) (int64, error) {
	return deleteInStepsWith(ctx, d, limit, func() error { return waitForCheckpoint(ctx, d) }, step)
}

// deleteInStepsWith is deleteInSteps with something else to do between the steps: for
// what can't wait for long.
func deleteInStepsWith(ctx context.Context, d *db.DB, limit int, between func() error, step func(tx *db.DB, n int) (int64, error)) (int64, error) {
	var total int64
	for n := 1; ; {
		var deleted int64
		var start time.Time
		if err := d.Transaction(ctx, func(tx *db.DB) error {
			start = time.Now() // it has the lock now
			var err error
			deleted, err = step(tx, n)
			return err
		}); err != nil {
			return total, err
		}
		took := max(time.Since(start), 1)
		total += deleted
		if deleted < int64(n) {
			return total, nil
		}
		n = int(min(float64(n)*float64(deleteStepTime)/float64(took), float64(2*n), float64(limit)))
		n = max(n, 1)
		select {
		case <-ctx.Done():
			return total, ctx.Err()
		case <-time.After(took):
		}
		if err := between(); err != nil {
			return total, err
		}
	}
}

// Deletions and imports write faster than a slow disk can take it. While SQLite's WAL has
// patientWALPages pages or more, they wait for checkpointRoutine to copy them. A longer
// WAL (db.LongWALPages) slows down all other writers too, so there is room left for what
// they write during that, which can take more than a minute. A variable, so that tests
// can make it small.
var patientWALPages = db.LongWALPages * 2 / 3

// waitForCheckpoint waits as patientWALPages says. On PostgreSQL there is no need.
func waitForCheckpoint(ctx context.Context, d *db.DB) error {
	if pool, ok := d.Client().ConnPool.(*db.SQLitePool); ok {
		return pool.WaitForCheckpoint(ctx, patientWALPages)
	}
	return nil
}
