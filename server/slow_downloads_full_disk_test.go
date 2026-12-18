//go:build linux && amd64

package server

import (
	"bytes"
	"context"
	"io"
	"os"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// fullAfter is a file that can't grow beyond n bytes, as on a disk that fills up.
func fullAfter(t *testing.T, n int64) *os.File {
	t.Helper()
	const memfdCreate, allowSealing, addSeals, sealGrow = 319, 2, 1033, 4
	name := []byte("full\x00")
	fd, _, errno := syscall.Syscall(memfdCreate, uintptr(unsafe.Pointer(&name[0])), allowSealing, 0)
	if errno != 0 {
		t.Skip("no memfd_create: ", errno)
	}
	f := os.NewFile(fd, "full")
	if err := f.Truncate(n); err != nil {
		t.Fatal(err)
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, fd, addSeals, sealGrow); errno != 0 {
		t.Fatal(errno)
	}
	return f
}

// When the disk fills up in the middle, what is in the file is still sent, and
// the rest from memory.
func TestReadAheadDiskFillsUp(t *testing.T) {
	want := randomBytes(5 << 20)
	full := fullAfter(t, 1200<<10)
	// As the only large one it may go over the limit of memory.
	r := &readAheads{memoryEach: 600 << 10, memoryMax: 1, create: func() (*os.File, error) { return full, nil }}
	sp := r.start(t.Context(), func(_ context.Context, w io.Writer) error {
		_, err := w.Write(want)
		return err
	})
	<-sp.done
	if memory, files, _ := r.holds(); files != 1<<20 || memory < 3<<20 {
		t.Errorf("%d bytes in memory and %d in files", memory, files)
	}
	var got []byte
	for {
		piece, err := sp.next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, piece...)
		time.Sleep(time.Millisecond)
	}
	sp.stop()
	if !bytes.Equal(got, want) {
		t.Errorf("got %d bytes, want %d", len(got), len(want))
	}
	if memory, files, n := r.holds(); memory != 0 || files != 0 || n != 0 {
		t.Errorf("%d downloads still hold %d bytes in memory and %d in files", n, memory, files)
	}
}
