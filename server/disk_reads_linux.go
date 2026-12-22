package server

import (
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

func init() {
	threadDiskReads = func() int64 {
		const rusageThread = 1 // package syscall doesn't have it
		var u syscall.Rusage
		if err := syscall.Getrusage(rusageThread, &u); err != nil {
			return 0
		}
		return int64(u.Inblock)
	}
	processDiskIO = func() (int64, bool) {
		var u syscall.Rusage
		err := syscall.Getrusage(syscall.RUSAGE_SELF, &u)
		return int64(u.Inblock) + int64(u.Oublock), err == nil
	}
	// With a file of its own: closing the database's would end SQLite's locks on it.
	seesDiskReads = func(dir string) bool {
		f, err := os.CreateTemp(dir, "cocoon-disk-*.tmp")
		if err != nil {
			return false
		}
		defer f.Close()
		_ = os.Remove(f.Name())
		page, seen := make([]byte, 4096), false
		if _, err := f.Write(page); err != nil || f.Sync() != nil {
			return false
		}
		// The first read can also load a part of this program, from another disk.
		for range 2 {
			if err := unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED); err != nil {
				return false
			}
			if seen, err = readsDisk(func() error {
				_, err := f.ReadAt(page, 0)
				return err
			}); err != nil {
				return false
			}
		}
		return seen
	}
}
