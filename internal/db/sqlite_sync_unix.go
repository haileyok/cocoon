//go:build unix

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

import "os"

func openToSync(name string) (*os.File, error) { return os.Open(name) }

func syncLikeSQLite(f *os.File) error {
	if r, err := C.sync_like_sqlite(C.int(f.Fd())); r != 0 {
		return err
	}
	return nil
}
