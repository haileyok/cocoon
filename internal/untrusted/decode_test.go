package untrusted

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// Only a few large texts are decoded at a time, and small ones don't wait for them.
func TestDecodeFewAtATime(t *testing.T) {
	places, largeTexts := largeTextPlaces, 3
	defer func() { largeTextPlaces = places }()
	synctest.Test(t, func(t *testing.T) {
		largeTextPlaces = make(chan struct{}, largeTexts) // one that is a part of the test's time
		var now, most, done atomic.Int32
		for range 5 * largeTexts {
			go Decode(t.Context(), smallText+1, func() error {
				most.Store(max(most.Load(), now.Add(1)))
				time.Sleep(time.Second)
				now.Add(-1)
				done.Add(1)
				return nil
			})
		}
		synctest.Wait()
		if n := int(now.Load()); n != largeTexts {
			t.Errorf("%d are decoded at once", n)
		}
		want := errors.New("bad")
		start := time.Now()
		if err := Decode(t.Context(), smallText, func() error { return want }); err != want || time.Since(start) > 0 {
			t.Errorf("a small one: %v after %v", err, time.Since(start))
		}
		// Whoever leaves stops waiting, and nothing is decoded for them.
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		if err := Decode(ctx, smallText+1, func() error { t.Error("decoded for nobody"); return nil }); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Millisecond {
			t.Errorf("got %v after %v", err, time.Since(start))
		}
		time.Sleep(10 * time.Second)
		if int(most.Load()) != largeTexts || int(done.Load()) != 5*largeTexts {
			t.Errorf("at most %d at once, %d in all", most.Load(), done.Load())
		}
	})
}

// A decoder that fails or panics gives its place back.
func TestDecodeGivesPlacesBack(t *testing.T) {
	for range 2 * cap(largeTextPlaces) {
		if err := Decode(t.Context(), smallText+1, func() error { return errors.New("bad") }); err == nil {
			t.Error("no error")
		}
		func() {
			defer func() { recover() }()
			Decode(t.Context(), smallText+1, func() error { panic("bad") })
		}()
	}
	if n := len(largeTextPlaces); n != 0 {
		t.Errorf("%d places are taken", n)
	}
}
