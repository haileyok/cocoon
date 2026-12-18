package untrusted

import (
	"errors"
	"strings"
	"testing"

	"github.com/bluesky-social/gttp"
)

type endless int

func (n *endless) Read(b []byte) (int, error) {
	if *n > 10*MaxText {
		return 0, errors.New("read on after the limit")
	}
	*n += endless(len(b))
	return len(b), nil
}

// A text that doesn't end isn't read any further than the limit.
func TestRead(t *testing.T) {
	if b, err := Read(new(endless)); !errors.Is(err, gttp.ErrResponseTooLarge) || b != nil {
		t.Errorf("got %d bytes, %v", len(b), err)
	}
	for size, want := range map[int]error{0: nil, MaxText: nil, MaxText + 1: gttp.ErrResponseTooLarge} {
		if b, err := Read(strings.NewReader(strings.Repeat("a", size))); err != want || err == nil && len(b) != size {
			t.Errorf("%d bytes: got %d, %v", size, len(b), err)
		}
	}
}
