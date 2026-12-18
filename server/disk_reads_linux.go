package server

import "syscall"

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
}
