package server

import "runtime"

// threadDiskReads is how much the current thread has read from the disk so far,
// SQLite's own reads included. It counts what the thread asked the disk for, the
// kernel's read ahead too, but neither what the page cache had nor what another
// thread was already reading. Only Linux tells, elsewhere it's always 0. A variable
// for tests.
var threadDiskReads = func() int64 { return 0 }

// readsDisk runs f and returns whether it had to read from the disk. f stays on one
// thread, but what it starts in other goroutines doesn't count. The answer may only
// decide how fast something is.
func readsDisk(f func() error) (bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	before := threadDiskReads()
	err := f()
	return threadDiskReads() > before, err
}

// processDiskIO is how much the whole process has read from the disk and written to
// files so far, and whether that is known. Only the difference between two calls says
// something. A variable for tests.
var processDiskIO = func() (n int64, known bool) { return 0, false }

// seesDiskReads finds out whether processDiskIO counts what this process reads from the
// disk that dir is on. It doesn't if another process reads the disk for it, as with FUSE,
// where writes count all the same. A variable for tests.
var seesDiskReads = func(dir string) bool { return false }
