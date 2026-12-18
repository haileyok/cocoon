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
}
