package db

import (
	"context"
	"database/sql"
	"os"
	"sync"
)

var keptOpen struct {
	sync.Mutex
	files []*os.File
}

// openForever returns db's file, and nil for a database in memory.
//
// The file stays open for as long as the process runs. Never close it: POSIX drops
// all of a process's locks on a file when it closes any descriptor of it. Without
// SQLite's, another process could take itself for the only user of the database and
// remove the WAL.
func openForever(ctx context.Context, db *sql.DB) (*os.File, error) {
	var name string
	err := db.QueryRowContext(ctx, "SELECT file FROM pragma_database_list WHERE name = 'main'").Scan(&name)
	if err != nil || name == "" {
		return nil, err
	}
	now, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	keptOpen.Lock()
	defer keptOpen.Unlock()
	for _, f := range keptOpen.files {
		if was, err := f.Stat(); err == nil && os.SameFile(was, now) {
			return f, nil
		}
	}
	f, err := openToSync(name)
	if err != nil {
		return nil, err
	}
	keptOpen.files = append(keptOpen.files, f) // or the garbage collector closes it
	return f, nil
}
