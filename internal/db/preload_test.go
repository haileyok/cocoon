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
	r := inOrder{size: size}
	r.ask = func(at, n int64) {
		if at != asked || n != preloadStep {
			t.Fatalf("asked for %d bytes at %d after %d", n, at, asked)
		}
		asked += n
		// A step more after the read that returned less.
		if under := asked - read; under >= calmAhead+preloadStep {
			t.Fatalf("%d bytes under way", under)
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
		return int(n), nil
	}
	if err := r.run(t.Context()); err != nil {
		t.Fatal(err)
	}
	if read != size || asked < size || most < calmAhead {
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

// In turns, the disk is free after each for as long as it took, or for nine times as long.
func TestReadInOrderInTurns(t *testing.T) {
	for _, c := range []struct {
		pace  Pace
		ahead int64
		pause time.Duration
	}{{Half, halfAhead, halfPause}, {Tenth, tenthAhead, tenthPause}} {
		testReadInOrderInTurns(t, c.pace, c.ahead, c.pause)
	}
}

func testReadInOrderInTurns(t *testing.T, pace Pace, ahead int64, pauses time.Duration) {
	synctest.Test(t, func(t *testing.T) {
		const size = 50<<20 + 5000
		var asked, read int64
		var busy, turn time.Duration
		last := time.Now()
		r := inOrder{size: size, pace: pace}
		r.ask = func(at, n int64) {
			if at == read { // a turn begins
				if pause := time.Since(last); pause != pauses*turn {
					t.Fatalf("a pause of %v after %v", pause, turn)
				}
				turn = 0
			}
			if asked += n; asked-read > ahead {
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
		if r.paused != pauses*(busy-turn) || time.Since(start) != busy+r.paused {
			t.Errorf("paused for %v, busy for %v of %v, the last turn %v", r.paused, busy, time.Since(start), turn)
		}

		// It ends in the middle of a pause.
		limit := time.Duration(ahead/preloadStep)*time.Millisecond + 500*time.Microsecond
		ctx, cancel := context.WithTimeout(t.Context(), limit)
		defer cancel()
		start = time.Now()
		r = inOrder{size: size, pace: r.pace, ask: func(_, _ int64) {}, read: func(p []byte, _ int64) (int, error) {
			time.Sleep(time.Millisecond)
			return len(p), nil
		}}
		if err := r.run(ctx); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != limit {
			t.Errorf("ended after %v: %v", time.Since(start), err)
		}
	})
}
