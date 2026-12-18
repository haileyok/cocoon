package db

import (
	"context"
	"errors"
	"io"
	"testing"
)

func TestReadInOrder(t *testing.T) {
	const size = 100<<20 + 5000
	var asked, read int64
	rush := true
	r := inOrder{size: size, rush: func() bool { return rush }}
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
