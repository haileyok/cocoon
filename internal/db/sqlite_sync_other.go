//go:build !unix

package db

import "os"

// Windows only syncs a file that is open for writing.
func openToSync(name string) (*os.File, error) { return os.OpenFile(name, os.O_RDWR, 0) }

func syncLikeSQLite(f *os.File) error { return f.Sync() }
