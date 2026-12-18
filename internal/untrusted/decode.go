package untrusted

import "context"

const (
	// smallText is the size up to which a text is decoded at once. Nearly all are
	// smaller, and even a bad one of this size takes only a few MB.
	smallText = 32 << 10
	// largeTexts is how many larger ones are decoded at a time.
	largeTexts = 4
)

var largeTextPlaces = make(chan struct{}, largeTexts)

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
