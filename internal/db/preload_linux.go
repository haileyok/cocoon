package db

/*
#define _GNU_SOURCE
#define _FILE_OFFSET_BITS 64 // or offsets have 32 on a 32-bit system
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

// libc's, like sync_like_sqlite: so that what replaces them to pretend a slow disk
// sees these reads too.
static void ask_for(int fd, long long at, long long n) {
	posix_fadvise(fd, at, n, POSIX_FADV_WILLNEED);
}

static ssize_t read_at(int fd, void *p, size_t n, long long at) {
	ssize_t r;
	do r = pread(fd, p, n, at); while (r < 0 && errno == EINTR);
	return r;
}
*/
import "C"

import (
	"fmt"
	"os"
	"unsafe"
)

const canPreload = true

func askFor(f *os.File) func(at, n int64) {
	return func(at, n int64) { C.ask_for(C.int(f.Fd()), C.longlong(at), C.longlong(n)) }
}

func readerOf(f *os.File) func(p []byte, at int64) (int, error) {
	return func(p []byte, at int64) (int, error) {
		n, err := C.read_at(C.int(f.Fd()), unsafe.Pointer(&p[0]), C.size_t(len(p)), C.longlong(at))
		if n < 0 {
			return 0, fmt.Errorf("reading %s: %w", f.Name(), err)
		}
		return int(n), nil
	}
}
