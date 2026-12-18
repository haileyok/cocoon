//go:build unix

package yield

import (
	"os"
	"runtime"
	"sync"
	"syscall"
)

// Now lets all goroutines go on that can, and all whose requests or answers have arrived.
func Now() {
	b, _ := bells.Get().(*bell)
	if b == nil {
		b = newBell()
	}
	if b.ring() {
		bells.Put(b)
	}
	// Go may have continued here first. This halves the wait of others (0.46 -> 0.2 ms beside
	// 8 that work on 4 processors); no test notices if it's missing.
	runtime.Gosched()
}

// A bell is a pipe. Who rings it waits for it like for a network connection, so Go has to
// ask the system what has arrived.
type bell struct {
	r, w *os.File
	conn syscall.RawConn // of r
}

// Pipes that nobody uses any more are closed by the garbage collector.
var bells sync.Pool

func newBell() *bell {
	r, w, err := os.Pipe()
	if err != nil {
		return &bell{}
	}
	conn, err := r.SyscallConn()
	if err != nil {
		return &bell{}
	}
	return &bell{r, w, conn}
}

// ring returns false if the bell is of no use any more.
func (b *bell) ring() bool {
	if b.conn == nil {
		return false
	}
	rung, heard := false, false
	var one [1]byte
	err := b.conn.Read(func(fd uintptr) bool {
		if !rung {
			// Only here: what comes before Read may be forgotten by it.
			rung = true
			_, err := b.w.Write(one[:])
			return err != nil
		}
		n, err := syscall.Read(int(fd), one[:])
		heard = n == 1
		return heard || err != syscall.EAGAIN && err != syscall.EINTR
	})
	return err == nil && heard
}
