package firehose

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	comatproto "github.com/jcalabro/atmos/api/comatproto"
)

// memPersister stores events in memory. Storing and broadcasting are separate
// steps, as they are in a database persister, so a test can act between them.
type memPersister struct {
	mu        sync.Mutex
	events    []*Event
	broadcast func(*Event)
	playbacks int
	// onPlayback runs at the start of the nth Playback call, from 1.
	onPlayback func(n int)
}

func (p *memPersister) SetEventBroadcaster(fn func(*Event)) { p.broadcast = fn }

func (p *memPersister) Persist(_ context.Context, e *Event) error {
	p.store(e)
	p.broadcast(e)
	return nil
}

func (p *memPersister) store(events ...*Event) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range events {
		e.SetSeq(int64(len(p.events) + 1))
		p.events = append(p.events, e)
	}
}

func (p *memPersister) Playback(_ context.Context, since int64, cb func(*Event) error) error {
	p.mu.Lock()
	p.playbacks++
	n, hook := p.playbacks, p.onPlayback
	p.mu.Unlock()
	if hook != nil {
		hook(n)
	}
	p.mu.Lock()
	events := slices.Clone(p.events)
	p.mu.Unlock()
	for _, e := range events {
		if e.Sequence() > since {
			if err := cb(e); err != nil {
				return err
			}
		}
	}
	return nil
}

func accountEvent() *Event {
	return &Event{RepoAccount: &comatproto.SyncSubscribeRepos_Account{Active: true, DID: "did:plc:x", Time: "2026-01-01T00:00:00Z"}}
}

// awaitSubscribers waits until n subscribers are on the live stream.
func awaitSubscribers(t *testing.T, em *EventManager, n int) {
	t.Helper()
	for range 2000 {
		em.subsLk.Lock()
		got := len(em.subs)
		em.subsLk.Unlock()
		if got == n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("never reached %d subscribers", n)
}

// readSeqs reads until seq last arrives.
func readSeqs(t *testing.T, ch <-chan *Event, last int64) []int64 {
	t.Helper()
	var got []int64
	for {
		select {
		case e, ok := <-ch:
			if !ok {
				t.Fatalf("stream closed after %v", got)
			}
			got = append(got, e.Sequence())
			if e.Sequence() >= last {
				return got
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no more events after %v, want up to %d", got, last)
		}
	}
}

// A repair stores #sync and #commit in one transaction and then broadcasts
// them one by one. A consumer that replays both just before the broadcast
// must not get the second one again from the live stream.
func TestSubscribeBatchIsNotRepeatedAtCrossover(t *testing.T) {
	p := &memPersister{}
	em := NewEventManager(p)
	batch := []*Event{accountEvent(), accountEvent()}
	p.store(batch...)

	since := int64(0)
	ch, cancel, err := em.Subscribe(context.Background(), "test", nil, &since)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	awaitSubscribers(t, em, 1) // the replay is over
	for _, e := range batch {
		p.broadcast(e)
	}
	_ = p.Persist(context.Background(), accountEvent())

	if got := readSeqs(t, ch, 3); !slices.Equal(got, []int64{1, 2, 3}) {
		t.Fatalf("delivered seqs %v, want each of 1 to 3 once", got)
	}
}

// A replay can hand out a whole batch before any of it is broadcast. A consumer
// that then reconnects from the batch's last event has nothing to replay, and
// must not get the earlier ones from the live stream.
func TestSubscribeDeliversNothingAtOrBelowTheCursor(t *testing.T) {
	p := &memPersister{}
	em := NewEventManager(p)
	batch := []*Event{accountEvent(), accountEvent(), accountEvent()}
	p.store(batch...)

	since := int64(3)
	ch, cancel, err := em.Subscribe(context.Background(), "test", nil, &since)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	awaitSubscribers(t, em, 1)
	for _, e := range batch {
		p.broadcast(e)
	}
	_ = p.Persist(context.Background(), accountEvent())

	if got := readSeqs(t, ch, 1); !slices.Equal(got, []int64{4}) {
		t.Fatalf("delivered seq %v after cursor 3, want 4", got)
	}
}

// A consumer that disconnects while its replay runs must not disturb the
// others: it used to join the live stream after its queue was closed, and the
// send on that closed queue aborted the broadcast for everyone behind it.
func TestSubscribeGoneDuringReplayDoesNotCostOthersEvents(t *testing.T) {
	p := &memPersister{}
	em := NewEventManager(p)
	replaying, resume, second := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var once sync.Once
	p.onPlayback = func(n int) {
		switch n {
		case 1:
			close(replaying)
			<-resume
		case 2:
			<-second // hold the window between joining and noticing open
		}
	}
	defer once.Do(func() { close(second) })

	since := int64(0)
	_, gone, err := em.Subscribe(context.Background(), "gone", nil, &since)
	if err != nil {
		t.Fatal(err)
	}
	<-replaying
	gone()
	close(resume)
	time.Sleep(50 * time.Millisecond) // let it join, if it is going to

	ch, cancel, err := em.Subscribe(context.Background(), "live", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	const n = 32
	var want []int64
	for i := range n {
		_ = p.Persist(context.Background(), accountEvent())
		want = append(want, int64(i+1))
	}
	if got := readSeqs(t, ch, n); !slices.Equal(got, want) {
		t.Fatalf("delivered seqs %v, want 1 to %d", got, n)
	}
}
