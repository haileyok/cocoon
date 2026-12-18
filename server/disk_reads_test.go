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
