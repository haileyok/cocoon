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
func deleteInSteps(ctx context.Context, d *db.DB, limit int, step func(tx *db.DB, n int) (int64, error)) (int64, error) {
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
	}
}
