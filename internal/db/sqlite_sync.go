package db

/*
#include <unistd.h>

// The call SQLite is built to make (see Fdatasync). libc's, so that what replaces
// that one to pretend a slow disk sees this one too.
static int sync_like_sqlite(int fd) {
#if HAVE_FDATASYNC && !defined(__APPLE__)
	return fdatasync(fd);
#else
	return fsync(fd);
#endif
}
*/
import "C"

import (
	"context"
	"database/sql"
	"fmt"
	"os"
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
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	openForever.Store(f, true)
	return func() error {
		if r, err := C.sync_like_sqlite(C.int(f.Fd())); r != 0 {
			return fmt.Errorf("syncing %s: %w", name, err)
		}
		return nil
	}, nil
}
