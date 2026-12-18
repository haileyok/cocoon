package server

import "runtime"

// threadDiskReads is how much the current thread has read from the disk so far. What
// the page cache had doesn't count. Only Linux tells, elsewhere it's always 0. A
// variable for tests.
var threadDiskReads = func() int64 { return 0 }

// readsDisk runs f and returns whether it had to read from the disk.
func readsDisk(f func() error) (bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	before := threadDiskReads()
	err := f()
	return threadDiskReads() > before, err
}
