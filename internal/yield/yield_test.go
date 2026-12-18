package yield

import (
	"runtime"
	"testing"
	"time"
)

// Work that leaves half of the processors to others doesn't stop.
func TestFewDontYield(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
	defer func(n int) { cores = n }(cores)
	cores = 4
	var all []Work
	for n := 1; n <= 4; n++ {
		all = append(all, Begin())
		defer all[n-1].End()
		w := &all[0]
		w.turn = time.Now().Add(time.Minute)
		if w.due() {
			t.Errorf("%d of four yield before their turn is over", n)
		}
		w.turn = time.Now().Add(-time.Hour)
		if due := w.due(); due != (n > 2) {
			t.Errorf("%d of four yield: %t", n, due)
		} else if !due && time.Since(w.turn) > time.Minute {
			t.Errorf("%d of four have no new turn", n)
		}
		w.turn = time.Now().Add(-time.Hour)
		if w.Often(); time.Since(w.turn) > time.Minute {
			t.Errorf("%d of four have no new turn after others went on", n)
		}
	}
}

// The server has two processors on one core, but work on one of them leaves nothing there.
func TestOneCore(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	defer func(n int) { cores = n }(cores)
	cores = 1
	w := Begin()
	defer w.End()
	w.turn = time.Now().Add(-time.Hour)
	if !w.due() {
		t.Error("work on the only core doesn't yield")
	}
}
