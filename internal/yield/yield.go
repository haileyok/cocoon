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
	"runtime"
	"sync/atomic"
	"time"
)

// Interval is how long work may go on before others have their turn.
const Interval = 250 * time.Microsecond

// Work is some long work of one goroutine, from Begin to End.
type Work struct{ turn time.Time }

var working atomic.Int64

// cores can be fewer than Go's processors (server/processors.go).
var cores = runtime.NumCPU()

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
	if 2*Working() > int64(min(cores, runtime.GOMAXPROCS(0))) {
		return true
	}
	w.turn = time.Now()
	return false
}
