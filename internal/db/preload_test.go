package db

import (
	"context"
	"errors"
	"io"
	"testing"
	"testing/synctest"
	"time"
)

func TestReadInOrder(t *testing.T) {
	const size = 100<<20 + 5000
	var asked, read int64
	rush := true
	r := inOrder{size: size, pace: func() Pace {
		if rush {
			return Rush
		}
		return One
	}}
	r.ask = func(at, n int64) {
		if at != asked || n != preloadStep {
			t.Fatalf("asked for %d bytes at %d after %d", n, at, asked)
		}
		asked += n
		// A step more after the read that returned less.
		if under := asked - read; under >= rushAhead+preloadStep || !rush && under >= calmAhead+preloadStep {
			t.Fatalf("%d bytes under way, rush %v", asked-read, rush)
		}
	}
	most := int64(0)
	r.read = func(p []byte, at int64) (int, error) {
		if at != read || at >= asked {
			t.Fatalf("read at %d, asked for %d, read %d", at, asked, read)
		}
		most = max(most, asked-read)
		n := min(int64(len(p)), size-at)
		if at == 3*preloadStep {
			n = 1000 // the system may return less
		}
		read += n
		if read > size/2 {
			rush = false
		}
		return int(n), nil
	}
	if err := r.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if read != size || asked < size || most < rushAhead-preloadStep {
		t.Fatalf("read %d of %d, asked for %d, at most %d under way", read, size, asked, most)
	}
}

func TestReadInOrderEnds(t *testing.T) {
	broken := errors.New("broken")
	for name, c := range map[string]struct {
		end  error
		want error
	}{"file got shorter": {nil, nil}, "end of file": {io.EOF, nil}, "error": {broken, broken}} {
		reads := 0
		r := inOrder{size: 1 << 30, ask: func(_, _ int64) {}, read: func(p []byte, _ int64) (int, error) {
			if reads++; reads == 3 {
				return 0, c.end
			}
			return len(p), nil
		}}
		if err := r.run(t.Context()); !errors.Is(err, c.want) || reads != 3 {
			t.Errorf("%s: %v after %d reads", name, err, reads)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	reads := 0
	r := inOrder{size: 1 << 30, ask: func(_, _ int64) {}, read: func(p []byte, _ int64) (int, error) {
		if reads++; reads == 3 {
			cancel()
		}
		return len(p), nil
	}}
	if err := r.run(ctx); !errors.Is(err, context.Canceled) || reads != 3 {
		t.Errorf("cancelled: %v after %d reads", err, reads)
	}
}

// At a tenth of the time the disk is free for nine times as long as each turn took.
func TestReadInOrderTenth(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const size = 50<<20 + 5000
		var asked, read int64
		var busy, turn time.Duration
		last := time.Now()
		r := inOrder{size: size, pace: func() Pace { return Tenth }}
		r.ask = func(at, n int64) {
			if at == read { // a turn begins
				if pause := time.Since(last); pause != tenthPause*turn {
					t.Fatalf("a pause of %v after %v", pause, turn)
				}
				turn = 0
			}
			if asked += n; asked-read > tenthAhead {
				t.Fatalf("%d bytes under way", asked-read)
			}
		}
		r.read = func(p []byte, at int64) (int, error) {
			took := time.Duration(1+at/preloadStep%7) * time.Millisecond
			time.Sleep(took)
			busy += took
			turn += took
			n := min(int64(len(p)), size-at)
			read += n
			last = time.Now()
			return int(n), nil
		}
		start := time.Now()
		if err := r.run(t.Context()); err != nil || read != size {
			t.Fatalf("read %d of %d: %v", read, size, err)
		}
		if r.paused != tenthPause*(busy-turn) || time.Since(start) != busy+r.paused {
			t.Errorf("paused for %v, busy for %v of %v, the last turn %v", r.paused, busy, time.Since(start), turn)
		}

		// It ends in the middle of a pause.
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		start = time.Now()
		r = inOrder{size: size, pace: r.pace, ask: func(_, _ int64) {}, read: func(p []byte, _ int64) (int, error) {
			time.Sleep(time.Millisecond)
			return len(p), nil
		}}
		if err := r.run(ctx); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != 20*time.Millisecond {
			t.Errorf("ended after %v: %v", time.Since(start), err)
		}
	})
}
