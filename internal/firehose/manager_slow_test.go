package firehose

import (
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"runtime"
	"sync"
	"testing"
	"time"
	"unsafe"
	"weak"

	comatproto "github.com/jcalabro/atmos/api/comatproto"
	lextypes "github.com/jcalabro/atmos/api/lextypes"
	"github.com/jcalabro/atmos/cbor"
)

func commitEvent(blocks int) *Event {
	commit := cbor.ComputeCID(cbor.CodecDagCBOR, []byte("commit"))
	return &Event{RepoCommit: &comatproto.SyncSubscribeRepos_Commit{
		Repo: "did:plc:x", Rev: "3l", Time: "2026-01-01T00:00:00Z", Blocks: bytes.Repeat([]byte{7}, blocks),
		Commit: lextypes.LexCIDLink{Link: commit.String()},
	}}
}

// untilTheEnd reads until the stream is closed. It fails unless the events come
// without a gap, from first. It returns the last one and the error at the end.
func untilTheEnd(t *testing.T, ch <-chan *Event, first int64) (last int64, tooSlow bool) {
	t.Helper()
	last = first - 1
	for {
		select {
		case e, ok := <-ch:
			switch {
			case !ok:
				return last, tooSlow
			case tooSlow:
				t.Fatalf("event %d after the error", e.Sequence())
			case e.Error != nil:
				tooSlow = e.Error.Error == ErrConsumerTooSlow
			case e.Sequence() != last+1:
				t.Fatalf("event %d after %d", e.Sequence(), last)
			default:
				last++
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("the stream is still open after %d", last)
		}
	}
}

// A consumer that reads nothing is cut off once too many events wait for it, or
// too many bytes. As from the reference, the next it gets is the error, also if it
// came with a cursor.
func TestSlowConsumerIsCutOff(t *testing.T) {
	for _, limit := range []struct {
		name         string
		blocks, want int
	}{
		{"events", 10, 64},
		{"bytes", 100_000, 10},
		{"one event over the limit of bytes", 3 << 20, 1},
	} {
		for _, cursor := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, cursor %v", limit.name, cursor), func(t *testing.T) {
				p := &memPersister{}
				em := NewEventManagerSized(p, 64, 1)
				em.maxWaiting = 1 << 20
				var since *int64
				if cursor {
					since = new(int64)
				}
				ch, cancel, err := em.Subscribe(t.Context(), "slow", nil, since)
				if err != nil {
					t.Fatal(err)
				}
				defer cancel()
				awaitSubscribers(t, em, 1)
				n := 0
				for ; len(em.subs) > 0 && n < 100; n++ {
					_ = p.Persist(context.Background(), commitEvent(limit.blocks))
				}
				// So many have left the queue, on their way to the consumer.
				const onTheWay = 2
				if n <= limit.want || n > limit.want+1+onTheWay {
					t.Errorf("cut off at event %d, want %d", n, limit.want+1)
				}
				last, tooSlow := untilTheEnd(t, ch, 1)
				if int(last) > onTheWay || !tooSlow {
					t.Errorf("got %d events, and the error: %v", last, tooSlow)
				}
			})
		}
	}
}

// One that takes as much as comes stays, however much that is in all.
func TestConsumerThatKeepsUpStays(t *testing.T) {
	p := &memPersister{}
	em := NewEventManagerSized(p, 8, 1)
	em.maxWaiting = 1 << 20
	ch, cancel, err := em.Subscribe(t.Context(), "fast", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	for seq := int64(1); seq <= 200; seq += 2 {
		_ = p.Persist(context.Background(), commitEvent(400_000))
		_ = p.Persist(context.Background(), commitEvent(int(seq)))
		readSeqs(t, ch, seq+1)
	}
}

// A commit waiting for consumers is in memory once, not decoded and encoded.
func TestQueuedCommitHoldsItsBlocksOnce(t *testing.T) {
	p := &memPersister{}
	em := NewEventManager(p)
	ch, cancel, err := em.Subscribe(t.Context(), "a", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	sent := commitEvent(50_000)
	_ = p.Persist(context.Background(), sent)
	got := <-ch
	if !bytes.Equal(got.RepoCommit.Blocks, sent.RepoCommit.Blocks) || got.Sequence() != 1 {
		t.Fatalf("event %d with %d bytes of blocks", got.Sequence(), len(got.RepoCommit.Blocks))
	}
	start := uintptr(unsafe.Pointer(unsafe.SliceData(got.Preserialized)))
	at := uintptr(unsafe.Pointer(unsafe.SliceData(got.RepoCommit.Blocks)))
	if at < start || at >= start+uintptr(len(got.Preserialized)) {
		t.Error("the blocks are in memory a second time")
	}
	if &got.RepoCommit.Blocks[0] == &sent.RepoCommit.Blocks[0] {
		t.Error("the event of the one who sent it was used")
	}
}

// What waited for a consumer that was cut off, or that left, is given up at once,
// also if the consumer takes nothing any more.
func TestQueueOfALostConsumerIsGivenUp(t *testing.T) {
	for _, leaves := range []bool{false, true} {
		p := &liveOnly{}
		em := NewEventManagerSized(p, 64, 1)
		ch, cancel, err := em.Subscribe(t.Context(), "slow", nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		var sent []weak.Pointer[byte]
		send := func() {
			evt := commitEvent(1000)
			evt.SetSeq(int64(len(sent) + 1))
			p.broadcast(evt)
			sent = append(sent, weak.Make(unsafe.SliceData(evt.Preserialized)))
		}
		held := func() (n int) {
			runtime.GC()
			for _, frame := range sent {
				if frame.Value() != nil {
					n++
				}
			}
			return n
		}
		for range 64 {
			send()
		}
		if n := held(); n != 64 {
			t.Fatalf("%d events are in memory, want 64", n)
		}
		if leaves {
			cancel()
		} else {
			for len(em.subs) > 0 {
				send()
			}
		}
		for wait := 0; held() > 2; wait++ { // those on their way to the consumer
			if wait == 1000 {
				t.Fatalf("leaves=%v: %d events are still in memory", leaves, held())
			}
			time.Sleep(time.Millisecond)
		}
		runtime.KeepAlive(ch)
		cancel()
	}
}

// liveOnly stores nothing.
type liveOnly struct{ broadcast func(*Event) }

func (p *liveOnly) Persist(context.Context, *Event) error                     { return nil }
func (p *liveOnly) Playback(context.Context, int64, func(*Event) error) error { return nil }
func (p *liveOnly) SetEventBroadcaster(fn func(*Event))                       { p.broadcast = fn }

// Whatever the consumers do, each gets all events after its cursor up to a
// point, and the error if it is cut off there.
func TestConsumersOfAnySpeed(t *testing.T) {
	p := &memPersister{}
	em := NewEventManagerSized(p, 32, 2)
	em.maxWaiting = 100_000
	stop := make(chan struct{})
	var all, sender sync.WaitGroup
	sender.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				_ = p.Persist(context.Background(), commitEvent(i%50*200))
				if i%10 == 0 {
					time.Sleep(time.Millisecond)
				}
			}
		}
	})
	for i := range 60 {
		all.Go(func() {
			random := rand.New(rand.NewPCG(uint64(i), 1))
			since := int64(0)
			for range 5 {
				ch, cancel, err := em.Subscribe(t.Context(), "any", nil, &since)
				if err != nil {
					t.Error(err)
					return
				}
				pause := time.Duration(random.IntN(400)) * time.Microsecond
				for range random.IntN(300) {
					e, ok := <-ch
					if !ok {
						t.Errorf("consumer %d: the stream ended without an error", i)
						break
					}
					if e.Error != nil {
						if _, ok := <-ch; ok {
							t.Errorf("consumer %d: an event after the error", i)
						}
						break
					}
					if e.Sequence() != since+1 {
						t.Errorf("consumer %d: event %d after %d", i, e.Sequence(), since)
					}
					since = e.Sequence()
					time.Sleep(pause)
				}
				if random.IntN(2) == 0 {
					go cancel()
				}
				cancel()
			}
		})
	}
	all.Wait()
	close(stop)
	sender.Wait()
	awaitSubscribers(t, em, 0)
}
