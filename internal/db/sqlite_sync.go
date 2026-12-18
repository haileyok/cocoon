package db

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
)

// openForever keeps the garbage collector from closing the files in it.
var openForever sync.Map

// openForSync returns a function that has the disk write what the system still
// keeps of db's file, and nil for a database in memory.
//
// The file stays open for as long as the process runs: POSIX drops all of a
// process's locks on a file when it closes any descriptor of it. Without
// SQLite's, another process could take itself for the only user of the database
// and remove the WAL.
func openForSync(ctx context.Context, db *sql.DB) (func() error, error) {
	var name string
	err := db.QueryRowContext(ctx, "SELECT file FROM pragma_database_list WHERE name = 'main'").Scan(&name)
	if err != nil || name == "" {
		return nil, err
	}
	f, err := openToSync(name)
	if err != nil {
		return nil, err
	}
	openForever.Store(f, true)
	return func() error {
		if err := syncLikeSQLite(f); err != nil {
			return fmt.Errorf("syncing %s: %w", name, err)
		}
		return nil
	}, nil
}
