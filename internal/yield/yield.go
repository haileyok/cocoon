// Package yield lets other goroutines go on during long work that never waits for
// anything, such as reading a large result from SQLite.
//
// Go takes the processor from such work only every 10 ms. It hardly notices when that work
// is in short calls to C, even if they wait for the disk. With one on each processor every
// request waits for tens of milliseconds, several times. runtime.Gosched helps with
// goroutines that could go on already, but not with requests that have just arrived: Go asks
// the system for those when it finds no goroutine to run, or else every 10 ms.
package yield

import (
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Interval is how long work may go on before others have their turn.
const Interval = 250 * time.Microsecond

// Work is some long work of one goroutine, from Begin to End.
type Work struct{ turn time.Time }

var working atomic.Int64

func Begin() Work {
	working.Add(1)
	return Work{time.Now()}
}

func (w *Work) End() { working.Add(-1) }

// Working is how much long work goes on at the moment.
func Working() int64 { return working.Load() }

// Often is to be called more often than Interval passes. If it has passed, others go on
// first, unless at least half of the processors are left for them anyway. If not, it takes
// about 20 ns.
func (w *Work) Often() {
	if w.due() {
		Now()
		w.turn = time.Now()
	}
}

func (w *Work) due() bool {
	if time.Since(w.turn) < Interval {
		return false
	}
	if 2*Working() > int64(runtime.GOMAXPROCS(0)) {
		return true
	}
	w.turn = time.Now()
	return false
}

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
		n, err := readFile(fd, one[:])
		heard = n == 1
		return heard || err != syscall.EAGAIN && err != syscall.EINTR
	})
	return err == nil && heard
}
