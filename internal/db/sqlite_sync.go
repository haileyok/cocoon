package db

import (
	"context"
	"database/sql"
	"fmt"
)

// openForSync returns a function that has the disk write what the system still
// keeps of db's file, and nil for a database in memory.
func openForSync(ctx context.Context, db *sql.DB) (func() error, error) {
	f, err := openForever(ctx, db)
	if f == nil {
		return nil, err
	}
	return func() error {
		if err := syncLikeSQLite(f); err != nil {
			return fmt.Errorf("syncing %s: %w", f.Name(), err)
		}
		return nil
	}, nil
}
