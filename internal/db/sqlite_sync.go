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
)

// openForSync returns a function that has the disk write what the system still
// keeps of db's file, and nil for a database in memory.
func openForSync(ctx context.Context, db *sql.DB) (func() error, error) {
	f, err := openForever(ctx, db)
	if f == nil {
		return nil, err
	}
	return func() error {
		if r, err := C.sync_like_sqlite(C.int(f.Fd())); r != 0 {
			return fmt.Errorf("syncing %s: %w", f.Name(), err)
		}
		return nil
	}, nil
}
