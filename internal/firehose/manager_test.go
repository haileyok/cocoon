package firehose

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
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
	// onPlayback runs at the start of the nth Playback call, from 1, and
	// afterPlayback when it has sent all it found.
	onPlayback, afterPlayback func(n int)
	// failPlayback is the number of the Playback call that fails, if any, and
	// failWith the error if it isn't the usual one.
	failPlayback int
	failWith     error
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
	n, hook, after := p.playbacks, p.onPlayback, p.afterPlayback
	p.mu.Unlock()
	if hook != nil {
		hook(n)
	}
	p.mu.Lock()
	events := slices.Clone(p.events)
	fails := n == p.failPlayback
	p.mu.Unlock()
	if fails {
		return cmp.Or(p.failWith, errors.New("the database is gone"))
	}
	for _, e := range events {
		if e.Sequence() > since {
			if err := cb(e); err != nil {
				return err
			}
		}
	}
	if after != nil {
		after(n)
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
	// Something to replay after joining.
	p.afterPlayback = func(n int) {
		if n == 1 {
			_ = p.Persist(context.Background(), accountEvent())
		}
	}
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
		want = append(want, int64(i+2))
	}
	if got := readSeqs(t, ch, n+1); !slices.Equal(got, want) {
		t.Fatalf("delivered seqs %v, want 2 to %d", got, n+1)
	}
}

func seqsTo(n int64) []int64 {
	var seqs []int64
	for i := range n {
		seqs = append(seqs, i+1)
	}
	return seqs
}

// expectNothing fails if another event comes soon.
func expectNothing(t *testing.T, ch <-chan *Event) {
	t.Helper()
	select {
	case e, ok := <-ch:
		t.Fatalf("got event %d (open %t), want none", e.Sequence(), ok)
	case <-time.After(20 * time.Millisecond):
	}
}

// Events stored after the replay has read its last and before the consumer is
// on the live stream come at once. They used to wait for the next live event,
// for as long as that took.
func TestSubscribeSendsWhatWasStoredWhileItJoined(t *testing.T) {
	for _, before := range []int{0, 3} {
		for _, gap := range []int{1, 1200} {
			p := &memPersister{}
			em := NewEventManager(p)
			for range before {
				_ = p.Persist(context.Background(), accountEvent())
			}
			p.afterPlayback = func(n int) {
				if n == 1 {
					for range gap {
						_ = p.Persist(context.Background(), accountEvent())
					}
				}
			}
			since := int64(0)
			ch, cancel, err := em.Subscribe(context.Background(), "test", nil, &since)
			if err != nil {
				t.Fatal(err)
			}
			last := int64(before + gap)
			if got := readSeqs(t, ch, last); !slices.Equal(got, seqsTo(last)) {
				t.Errorf("%d events, then %d while joining: got %v", before, gap, got)
			}
			expectNothing(t, ch)
			_ = p.Persist(context.Background(), accountEvent())
			if got := readSeqs(t, ch, last+1); !slices.Equal(got, []int64{last + 1}) {
				t.Errorf("the next live event came as %v, want %d", got, last+1)
			}
			cancel()
		}
	}
}

// The consumer joins between the broadcasts of events that were stored
// together, and more come while it replays what it has missed.
func TestSubscribeJoinsInTheMiddleOfABatch(t *testing.T) {
	p := &memPersister{}
	em := NewEventManager(p)
	batch := []*Event{accountEvent(), accountEvent(), accountEvent(), accountEvent()}
	p.afterPlayback = func(n int) {
		if n == 1 {
			p.store(batch...)
			p.broadcast(batch[0])
			p.broadcast(batch[1])
		}
	}
	p.onPlayback = func(n int) {
		if n == 2 {
			p.broadcast(batch[2])
			p.broadcast(batch[3])
			_ = p.Persist(context.Background(), accountEvent())
		}
	}
	since := int64(0)
	ch, cancel, err := em.Subscribe(context.Background(), "test", nil, &since)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	if got := readSeqs(t, ch, 5); !slices.Equal(got, seqsTo(5)) {
		t.Errorf("got %v, want each of 1 to 5 once", got)
	}
	expectNothing(t, ch)
}

// A consumer that leaves while it replays what it missed: its channel closes,
// it is off the live stream, and the others get every event.
func TestSubscribeGoneWhileItCatchesUp(t *testing.T) {
	p := &memPersister{}
	em := NewEventManagerSized(p, 64, 1)
	other, cancel, err := em.Subscribe(context.Background(), "other", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	replaying, resume := make(chan struct{}), make(chan struct{})
	p.afterPlayback = func(n int) {
		if n == 1 {
			for range 10 { // more than fit in its channel
				_ = p.Persist(context.Background(), accountEvent())
			}
		}
	}
	p.onPlayback = func(n int) {
		if n == 2 {
			close(replaying)
			<-resume
		}
	}
	since := int64(0)
	ch, gone, err := em.Subscribe(context.Background(), "gone", nil, &since)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-replaying:
	case <-time.After(5 * time.Second):
		t.Fatal("it did not look for what it missed")
	}
	gone()
	_ = p.Persist(context.Background(), accountEvent())
	close(resume)
	// Nobody reads its channel any more, and it has to end all the same. If it
	// waited for a reader, it would send the rest now.
	time.Sleep(20 * time.Millisecond)
	left := 0
	for closed := false; !closed; left++ {
		select {
		case _, ok := <-ch:
			closed = !ok
		case <-time.After(5 * time.Second):
			t.Fatal("its channel was never closed")
		}
	}
	if left > 10 {
		t.Error("the replay went on after the consumer had left")
	}
	awaitSubscribers(t, em, 1)
	_ = p.Persist(context.Background(), accountEvent())
	if got := readSeqs(t, other, 12); !slices.Equal(got, seqsTo(12)) {
		t.Errorf("the other consumer got %v, want 1 to 12", got)
	}
}

// If what the consumer missed can't be read, its stream ends and it comes back
// with its cursor. It must not go on with later events.
func TestSubscribeEndsIfItCannotCatchUp(t *testing.T) {
	p := &memPersister{failPlayback: 2}
	em := NewEventManager(p)
	_ = p.Persist(context.Background(), accountEvent())
	p.afterPlayback = func(n int) {
		if n == 1 {
			_ = p.Persist(context.Background(), accountEvent())
		}
	}
	since := int64(0)
	ch, cancel, err := em.Subscribe(context.Background(), "test", nil, &since)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	if got := readSeqs(t, ch, 1); !slices.Equal(got, []int64{1}) {
		t.Errorf("got %v, want 1", got)
	}
	select {
	case e, ok := <-ch:
		if ok {
			t.Errorf("got event %d, want the end of the stream", e.Sequence())
		}
	case <-time.After(5 * time.Second):
		t.Error("the stream did not end")
	}
	awaitSubscribers(t, em, 0) // before the consumer has noticed
}

// A consumer that leaves during the replay is no fault, whether the replay notices it or
// its query does. A replay that fails is one, whatever the error.
func TestPlaybackLogLevels(t *testing.T) {
	canceled := fmt.Errorf("failed to query events: %w", context.Canceled)
	for _, tt := range []struct {
		name, level string
		failWith    error
		leaves      func(cancelContext, cancelSubscription func())
	}{
		{name: "it leaves between two events", level: "INFO", leaves: func(_, gone func()) { gone() }},
		{name: "it leaves during a query", level: "INFO", failWith: canceled, leaves: func(cancel, _ func()) { cancel() }},
		{name: "the query fails while it is there", level: "ERROR", failWith: errors.New("disk I/O error")},
		{name: "the query fails when it has left", level: "ERROR", failWith: errors.New("disk I/O error"), leaves: func(cancel, _ func()) { cancel() }},
		{name: "a query is cancelled while it is there", level: "ERROR", failWith: canceled},
	} {
		t.Run(tt.name, func(t *testing.T) {
			replaying, resume := make(chan struct{}), make(chan struct{})
			p := &memPersister{failWith: tt.failWith, onPlayback: func(int) { close(replaying); <-resume }}
			if tt.failWith != nil {
				p.failPlayback = 1
			}
			for range 5 { // more than fit in its channel
				p.store(accountEvent())
			}
			var log bytes.Buffer
			em := NewEventManagerSized(p, 64, 1)
			em.log = slog.New(slog.NewTextHandler(&log, nil))
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			since := int64(0)
			ch, gone, err := em.Subscribe(ctx, "test", nil, &since)
			if err != nil {
				t.Fatal(err)
			}
			defer gone()
			<-replaying
			if tt.leaves != nil {
				tt.leaves(cancel, gone)
			}
			close(resume)
			if tt.failWith == nil {
				time.Sleep(20 * time.Millisecond) // reading would let it go on
			}
			for range ch {
			}
			if n := strings.Count(log.String(), "events playback"); n != 1 || !strings.Contains(log.String(), "level="+tt.level+" ") {
				t.Errorf("got %q, want one line at %s", log.String(), tt.level)
			}
		})
	}
}

// What a slow consumer missed while it joined must not use up its queue: live
// events wait there only while they can't be sent, and not while the replay
// sends the same events from the store.
func TestSubscribeSlowConsumerKeepsItsQueue(t *testing.T) {
	const queue = 64
	p := &memPersister{}
	em := NewEventManagerSized(p, queue, 1)
	persist := func(n int) {
		for range n {
			_ = p.Persist(context.Background(), accountEvent())
		}
	}
	p.afterPlayback = func(n int) {
		if n == 1 {
			persist(1)
		}
	}
	p.onPlayback = func(n int) {
		if n == 2 {
			persist(queue) // it is full now
		}
	}
	since := int64(0)
	ch, cancel, err := em.Subscribe(context.Background(), "slow", nil, &since)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	read := func(from, to int64) {
		t.Helper()
		if got := readSeqs(t, ch, to); !slices.Equal(got, seqsTo(to)[from-1:]) {
			t.Fatalf("got %v, want %d to %d", got, from, to)
		}
	}
	read(1, 1+queue/2)
	persist(queue / 2) // as many as it has read
	read(2+queue/2, 1+queue+queue/2)
}

// Consumers join at any moment while events are stored. When that stops, each
// has every event after its cursor, once and in order.
func TestSubscribeWhileEventsAreStored(t *testing.T) {
	const n = 3000
	p := &memPersister{}
	em := NewEventManager(p)
	var consumers sync.WaitGroup
	for i := range 60 {
		consumers.Go(func() {
			for { // join after 50, 100, 150... events
				p.mu.Lock()
				stored := len(p.events)
				p.mu.Unlock()
				if stored >= 50*i {
					break
				}
				time.Sleep(10 * time.Microsecond)
			}
			since := int64(25 * i)
			ch, cancel, err := em.Subscribe(context.Background(), "test", nil, &since)
			if err != nil {
				t.Error(err)
				return
			}
			defer cancel()
			for want := since + 1; want <= n; want++ {
				select {
				case e, ok := <-ch:
					if !ok || e.Sequence() != want {
						t.Errorf("consumer %d got %d (open %t), want %d", i, e.Sequence(), ok, want)
						return
					}
				case <-time.After(5 * time.Second):
					t.Errorf("consumer %d still waits for %d of %d", i, want, n)
					return
				}
			}
		})
	}
	for range n {
		_ = p.Persist(context.Background(), accountEvent())
		time.Sleep(time.Microsecond)
	}
	consumers.Wait()
}
