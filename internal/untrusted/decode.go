package untrusted

import (
	"context"
	"runtime"
)

// smallText is the size up to which a text is decoded at once. Nearly all are smaller,
// and even a bad one of this size takes only a few MB.
const smallText = 32 << 10

// largeTextPlaces has a place for each larger text that is decoded. One of 512 KB can
// take 0.1 s, so they get a quarter of the processors at most, and there are four in
// all because of the memory they take.
var largeTextPlaces = make(chan struct{}, min(4, max(1, runtime.GOMAXPROCS(0)/4)))

// Decode calls decode, which reads a text of n bytes that another server sent. A text
// can take 100 times its size while it is decoded, so only a few large ones are at a
// time. The others wait, or give up when ctx ends.
//
// The text has to have arrived by then: a server that sends slowly mustn't keep a place.
func Decode(ctx context.Context, n int, decode func() error) error {
	if n > smallText {
		select {
		case largeTextPlaces <- struct{}{}:
			defer func() { <-largeTextPlaces }()
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return decode()
}
