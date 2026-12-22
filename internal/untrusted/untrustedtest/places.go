// Package untrustedtest helps to test what uses untrusted.
package untrustedtest

import (
	"context"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/untrusted"
)

// TakePlaces takes all places for decoding large texts, until the test ends.
func TakePlaces(t *testing.T) {
	t.Helper()
	for {
		taken := make(chan bool)
		go untrusted.Decode(t.Context(), untrusted.MaxText, func() error {
			close(taken)
			<-t.Context().Done()
			return nil
		})
		select {
		case <-taken:
		case <-time.After(100 * time.Millisecond):
			return
		}
	}
}

// NeedsPlace checks that do waits for a place. It is called while all are taken.
func NeedsPlace(t *testing.T, what string, do func(context.Context) error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := do(ctx); err == nil || ctx.Err() == nil {
		t.Errorf("%s didn't wait: %.300v", what, err)
	}
}
