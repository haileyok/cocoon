//go:build linux

package server

import (
	"os"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// What the page cache doesn't have counts as read from the disk, the rest doesn't.
func TestReadsDisk(t *testing.T) {
	f, err := os.Open("repo.go") // not in /tmp, which may be in memory
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	buf := make([]byte, 4096)
	mapped, err := syscall.Mmap(int(f.Fd()), 0, len(buf), syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Munmap(mapped)
	cached := func() bool {
		var in byte
		if _, _, e := syscall.Syscall(syscall.SYS_MINCORE, uintptr(unsafe.Pointer(&mapped[0])), uintptr(len(mapped)), uintptr(unsafe.Pointer(&in))); e != 0 {
			t.Fatal(e)
		}
		return in&1 == 1
	}
	read := func() bool {
		cold, err := readsDisk(func() error {
			_, err := f.ReadAt(buf, 0)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return cold
	}
	read()
	if !cached() {
		t.Skip("this file system has a cache of its own")
	}
	if read() {
		t.Error("a read from memory counted as one from the disk")
	}
	if err := unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED); err != nil {
		t.Fatal(err)
	}
	if cached() {
		t.Skip("the page cache doesn't let go of the file")
	}
	if !read() {
		t.Error("a read from the disk didn't count")
	}
}

// What another goroutine reads and writes counts for the process. A write counts
// when a page of a file gets something new, not when the disk has it.
func TestProcessDiskIO(t *testing.T) {
	uses := func(what string, do func()) {
		t.Helper()
		before, known := processDiskIO()
		if !known {
			t.Fatal("not known")
		}
		done := make(chan struct{})
		go func() { defer close(done); do() }()
		<-done
		if after, _ := processDiskIO(); after <= before {
			t.Errorf("%s didn't count: %d, then %d", what, before, after)
		}
	}
	f, err := os.CreateTemp(".", "disk-io-*.tmp") // not in /tmp, which may be in memory
	if err != nil {
		t.Skip(err)
	}
	defer os.Remove(f.Name())
	defer f.Close()
	onDisk(t, f)
	page := make([]byte, 1<<16)
	uses("a write", func() {
		if _, err := f.Write(page); err != nil {
			t.Error(err)
		}
	})
	if err := f.Sync(); err != nil {
		t.Fatal(err)
	}
	if err := unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED); err != nil {
		t.Fatal(err)
	}
	uses("a read", func() {
		if _, err := f.ReadAt(page, 0); err != nil {
			t.Error(err)
		}
	})
}

func onDisk(t *testing.T, f *os.File) {
	t.Helper()
	var fs syscall.Statfs_t
	const tmpfs = 0x01021994
	if err := syscall.Fstatfs(int(f.Fd()), &fs); err != nil || fs.Type == tmpfs {
		t.Skip("not on a disk", err)
	}
}

func TestSeesDiskReads(t *testing.T) {
	if seesDiskReads("/dev/shm") {
		t.Error("memory counts as a disk")
	}
	if seesDiskReads(t.TempDir() + "/none") {
		t.Error("a directory that doesn't exist is on a disk that can be seen")
	}
	dir, err := os.MkdirTemp(".", "disk-seen-*.tmp") // not in /tmp, which may be in memory
	if err != nil {
		t.Skip(err)
	}
	defer os.RemoveAll(dir)
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	onDisk(t, f)
	if !seesDiskReads(dir) {
		t.Error("reads from the disk don't count")
	}
	if left, err := f.Readdirnames(-1); err != nil || len(left) != 0 {
		t.Errorf("left behind: %v, %v", left, err)
	}
}
