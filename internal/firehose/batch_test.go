package firehose

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

// An event goes out at once if nothing else waits. What comes while the consumer
// is busy waits for it, and then goes together, up to a limit.
func TestBatches(t *testing.T) {
	for _, cursor := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			p := &memPersister{}
			em := NewEventManager(p)
			var since *int64
			last := int64(0)
			if cursor {
				p.store(commitEvent(10), commitEvent(10), commitEvent(10))
				since = new(int64)
			}
			ch, cancel, err := em.SubscribeBatches(t.Context(), "test", nil, since)
			if err != nil {
				t.Fatal(err)
			}
			defer cancel()
			synctest.Wait()
			// next takes a batch, without waiting for it.
			next := func() []*Event {
				t.Helper()
				synctest.Wait()
				select {
				case batch := <-ch:
					for _, evt := range batch {
						if last++; evt.Sequence() != last {
							t.Fatalf("event %d, want %d", evt.Sequence(), last)
						}
					}
					return batch
				default:
					return nil
				}
			}
			if cursor {
				for range 3 {
					if n := len(next()); n != 1 {
						t.Fatalf("%d stored events at once", n)
					}
				}
			}
			start := time.Now()
			for range 5 {
				_ = p.Persist(context.Background(), commitEvent(10))
				if n := len(next()); n != 1 || time.Since(start) != 0 {
					t.Fatalf("a single event: %d after %s", n, time.Since(start))
				}
				if n := len(next()); n != 0 {
					t.Fatalf("%d events after the only one", n)
				}
			}

			for _, tc := range []struct{ events, size, most int }{{1000, 10, maxBatch}, {40, 100_000, 3}, {5, maxBatchBytes, 1}} {
				for range tc.events {
					_ = p.Persist(context.Background(), commitEvent(tc.size))
				}
				to, batches, largest := last+int64(tc.events), 0, 0
				for last < to {
					batch := next()
					if batch == nil {
						t.Fatalf("no more after %d, want up to %d", last, to)
					}
					batches++
					largest = max(largest, len(batch))
				}
				// Some may have been on their way with less.
				if most := tc.events/tc.most + 2 + DefaultCrossoverBufferSize; batches > most || largest != tc.most {
					t.Errorf("%d events of %d bytes came in %d batches of up to %d, want at most %d and %d", tc.events, tc.size, batches, largest, most, tc.most)
				}
			}
			if n := len(next()); n != 0 || time.Since(start) != 0 {
				t.Errorf("%d events too many, after %s", n, time.Since(start))
			}
		})
	}
}

// The error for a consumer that is too slow is the last event, in a batch of its
// own.
func TestBatchOfATooSlowConsumer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := &memPersister{}
		em := NewEventManagerSized(p, 100, 1)
		ch, cancel, err := em.SubscribeBatches(t.Context(), "slow", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer cancel()
		for len(em.subs) > 0 {
			_ = p.Persist(context.Background(), commitEvent(10))
		}
		last := int64(0)
		for batch := range ch {
			for _, evt := range batch {
				if evt.Error != nil {
					if evt.Error.Error != ErrConsumerTooSlow || len(batch) != 1 {
						t.Errorf("the error is %+v, among %d", evt.Error, len(batch))
					}
					if _, more := <-ch; more {
						t.Error("something comes after the error")
					}
					return
				}
				if last++; evt.Sequence() != last {
					t.Fatalf("event %d, want %d", evt.Sequence(), last)
				}
			}
		}
		t.Error("the stream ended without an error")
	})
}
