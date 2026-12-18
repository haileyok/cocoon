package firehose

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// countingPersister counts the events it has handed out.
type countingPersister struct {
	*memPersister
	given atomic.Int64
}

func (p *countingPersister) Playback(ctx context.Context, since int64, cb func(*Event) error) error {
	return p.memPersister.Playback(ctx, since, func(e *Event) error {
		p.given.Add(1)
		return cb(e)
	})
}

// An event can have 2 MB, and anybody can ask for a replay. One whose consumer
// doesn't read must wait in the store, not in memory.
func TestSubscribeReplayWaitsForItsConsumer(t *testing.T) {
	const stored = 1000
	p := &countingPersister{memPersister: &memPersister{}}
	em := NewEventManager(p)
	for range stored {
		p.store(accountEvent())
	}
	since := int64(0)
	ch, cancel, err := em.Subscribe(context.Background(), "test", nil, &since)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()

	var given int64
	for still := 0; still < 20; time.Sleep(5 * time.Millisecond) {
		if n := p.given.Load(); n == given && n > 0 {
			still++
		} else {
			given, still = n, 0
		}
	}
	if given > 8 {
		t.Errorf("%d events were taken from the store for a consumer that reads none", given)
	}
	if got := readSeqs(t, ch, stored); !slices.Equal(got, seqsTo(stored)) {
		t.Errorf("the consumer then got %d events, want each of %d once", len(got), stored)
	}
}
