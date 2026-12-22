// Portions copied or ported from indigo (MIT); see third_party/indigo/LICENSE.

package firehose

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

// Persister stores sequenced events and replays them. It assigns each event
// its seq and hands it to the broadcaster once it is durable.
type Persister interface {
	Persist(ctx context.Context, e *Event) error
	Playback(ctx context.Context, since int64, cb func(*Event) error) error
	SetEventBroadcaster(func(*Event))
}

// The event counters are not labeled by subscriber: Subscribe's ident comes
// from the client (its address and User-Agent), and a label series per ident
// would never be deleted.
var (
	eventsEnqueued = promauto.NewCounter(prometheus.CounterOpts{
		Name: "cocoon_events_enqueued_for_broadcast_total",
		Help: "Total number of events enqueued to broadcast to subscribers",
	})

	eventsBroadcast = promauto.NewCounter(prometheus.CounterOpts{
		Name: "cocoon_events_broadcast_total",
		Help: "Total number of events broadcast to subscribers",
	})
)

// DefaultMaxWaiting is how many bytes of events may wait for one consumer. It is
// for all of them together, too: they wait for the same events, which are in
// memory once. DefaultBufferSize events of 8 KB fit, and an average commit has 5,
// so it takes unusual ones, of up to 2 MB, for this limit to come first.
const DefaultMaxWaiting = 128 << 20

// Default buffer sizes. The first is as in indigo's EventManager. The second,
// for events on their way from a replay to its consumer, is 512 there. A replay
// can wait in the store instead: anybody can ask for one, and an event can have
// 2 MB. More places make it faster only if a whole page of DbPersister.Playback
// fits.
const (
	DefaultBufferSize          = 16 << 10
	DefaultCrossoverBufferSize = 4
)

// ErrPlaybackShutdown and ErrCaughtUp end a playback early.
var (
	ErrPlaybackShutdown = fmt.Errorf("playback shutting down")
	ErrCaughtUp         = fmt.Errorf("caught up")
)

// ErrConsumerTooSlow is the error frame name sent to a dropped subscriber.
const ErrConsumerTooSlow = "ConsumerTooSlow"

// EventManager fans persisted events out to subscribers. Its semantics are
// copied from indigo's events.EventManager:
//
//   - each subscriber has a live queue of bufferSize events and maxWaiting bytes;
//     a subscriber whose queue is full is removed, and gets a ConsumerTooSlow
//     error frame instead of what is in it;
//   - a subscription with a cursor replays from the store, then joins the live
//     stream, then replays again so nothing between the two is lost, and live
//     events already replayed are not sent twice.
//
// With the error, indigo sends what was in the queue first. The reference PDS
// doesn't, and a consumer gets that again when it comes back with its cursor.
//
// The second replay differs from indigo's. That one starts with the first live
// event, and so what it has to send waits for one. This one starts at once, as
// in the reference PDS, and ends with the last event broadcast before the
// subscription joined.
type EventManager struct {
	// subsLk guards subs, the sending side of their queues, and lastSeq, the
	// newest event that was broadcast to them.
	subsLk  sync.Mutex
	subs    []*Subscriber
	lastSeq int64

	// The number of events broadcast so far, and ends[n%len(ends)] for the last
	// of them: how many bytes the first n had. Every queue holds the newest
	// events, so that tells how large it is. That is only true for a subscriber
	// whose filter lets every event through, as subscribeRepos' does: one that
	// takes only some, say the large ones, has more waiting than this says.
	broadcast int
	ends      []int64

	bufferSize          int
	crossoverBufferSize int
	maxWaiting          int64

	persister Persister

	log *slog.Logger
}

// NewEventManager wires a broadcaster to its persister.
func NewEventManager(persister Persister) *EventManager {
	return NewEventManagerSized(persister, DefaultBufferSize, DefaultCrossoverBufferSize)
}

// NewEventManagerSized is NewEventManager with explicit buffer sizes, for tests.
func NewEventManagerSized(persister Persister, bufferSize, crossoverBufferSize int) *EventManager {
	em := &EventManager{
		bufferSize:          bufferSize,
		crossoverBufferSize: crossoverBufferSize,
		maxWaiting:          DefaultMaxWaiting,
		ends:                make([]int64, bufferSize+2),
		persister:           persister,
		log:                 slog.Default().With("system", "events"),
	}
	persister.SetEventBroadcaster(em.broadcastEvent)
	return em
}

// Subscriber is one live subscription.
type Subscriber struct {
	// outgoing is read only by the subscription's own goroutine, so that nothing
	// comes after a gap when the queue is given up.
	outgoing chan *Event

	tooSlow chan struct{} // closed when the subscriber is dropped

	filter func(*Event) bool

	gone bool // the consumer left; guarded by subsLk

	ident            string
	enqueuedCounter  prometheus.Counter
	broadcastCounter prometheus.Counter
}

func (em *EventManager) broadcastEvent(evt *Event) {
	defer func() {
		if r := recover(); r != nil {
			em.log.Error("caught panic in broadcastEvent", "recover", r)
		}
	}()

	// the main thing we do is send it out, so encode once
	if err := evt.Preserialize(); err != nil {
		em.log.Error("broadcast serialize failed", "err", err)
		// serialize isn't going to go better later, this event is cursed
		return
	}
	evt = evt.withBlocksOnce()

	em.subsLk.Lock()
	defer em.subsLk.Unlock()

	if seq := evt.Sequence(); seq > 0 {
		em.lastSeq = seq
	}
	end := em.ends[em.broadcast%len(em.ends)] + int64(len(evt.Preserialized))
	em.broadcast++
	em.ends[em.broadcast%len(em.ends)] = end

	for i := len(em.subs) - 1; i >= 0; i-- {
		s := em.subs[i]
		if !s.filter(evt) {
			continue
		}
		s.enqueuedCounter.Inc()
		s.broadcastCounter.Inc()
		// Nothing else sends to the queue, so it doesn't grow meanwhile.
		waiting := len(s.outgoing)
		bytes := end - em.ends[(em.broadcast-1-waiting)%len(em.ends)]
		if waiting < em.bufferSize && (bytes <= em.maxWaiting || waiting == 0) {
			s.outgoing <- evt
			continue
		}
		em.log.Warn("dropping slow consumer due to event overflow", "bufferSize", waiting, "bytes", bytes, "ident", s.ident)
		close(s.tooSlow)
		em.removeLocked(s)
	}
}

// AddEvent persists an event, which broadcasts it. A persist failure is logged
// and swallowed, as indigo's AddEvent does.
func (em *EventManager) AddEvent(ctx context.Context, ev *Event) error {
	if err := em.persister.Persist(ctx, ev); err != nil {
		em.log.Error("failed to persist outbound event", "err", err)
	}
	return nil
}

// A batch ends with the event that reaches one of these.
const (
	maxBatch      = 64
	maxBatchBytes = 256 << 10
)

// Subscribe returns a channel of events and a cleanup function. With a nil
// since, the channel carries live events only; otherwise it replays every
// stored event after since first.
func (em *EventManager) Subscribe(ctx context.Context, ident string, filter func(*Event) bool, since *int64) (<-chan *Event, func(), error) {
	return subscribe(ctx, em, ident, filter, since, 1, func(batch []*Event) *Event { return batch[0] })
}

// SubscribeBatches is Subscribe for a consumer that can take several events at
// once: with each it gets the live ones that wait behind it. None waits for
// others to come. Stored events and an error come alone.
func (em *EventManager) SubscribeBatches(ctx context.Context, ident string, filter func(*Event) bool, since *int64) (<-chan []*Event, func(), error) {
	return subscribe(ctx, em, ident, filter, since, maxBatch, func(batch []*Event) []*Event { return batch })
}

// subscribe hands out batches of at most the given number of events, in the form
// that pack gives them.
func subscribe[T any](ctx context.Context, em *EventManager, ident string, filter func(*Event) bool, since *int64, most int, pack func([]*Event) T) (<-chan T, func(), error) {
	if filter == nil {
		filter = func(*Event) bool { return true }
	}

	sub := &Subscriber{
		ident:            ident,
		outgoing:         make(chan *Event, em.bufferSize),
		tooSlow:          make(chan struct{}),
		filter:           filter,
		enqueuedCounter:  eventsEnqueued,
		broadcastCounter: eventsBroadcast,
	}

	// done is closed when the consumer leaves.
	done := make(chan struct{})
	cleanup := sync.OnceFunc(func() {
		close(done)
		em.rmSubscriber(sub)
	})

	out := make(chan T, em.crossoverBufferSize)

	if since == nil {
		em.addSubscriber(sub)
		go func() {
			defer close(out)
			forward(sub, out, done, 0, most, pack)
		}()
		return out, cleanup, nil
	}

	go func() {
		defer close(out)

		lastSeq := *since
		// replay sends the stored events after lastSeq up to the one with the
		// number last. It reports whether it could.
		replay := func(last int64) bool {
			err := em.persister.Playback(ctx, lastSeq, func(e *Event) error {
				if e.Sequence() > last {
					return ErrCaughtUp
				}
				select {
				case <-done:
					return ErrPlaybackShutdown
				case <-sub.tooSlow:
					return ErrCaughtUp // what is left out here, forward must not go past
				case out <- pack([]*Event{e}):
					lastSeq = e.Sequence()
					return nil
				}
			})
			switch {
			case err == nil, errors.Is(err, ErrCaughtUp):
				return true
			case errors.Is(err, ErrPlaybackShutdown), errors.Is(err, context.Canceled) && ctx.Err() != nil:
				em.log.Info("events playback", "err", err) // the consumer left
			default:
				em.log.Error("events playback", "err", err)
			}
			return false
		}

		// run playback to get through *most* of the events, getting our
		// current cursor close to realtime
		if !replay(math.MaxInt64) {
			return
		}

		// now, start buffering events from the live stream, unless the
		// consumer is gone
		missed, ok := em.addSubscriber(sub)
		if !ok {
			return
		}
		defer em.rmSubscriber(sub)

		// What was broadcast between the replay and joining is only in the
		// store. All later events come live, so don't follow the store any
		// further: they fill the queue, which nobody reads meanwhile.
		if missed > lastSeq && !replay(missed) {
			return
		}
		forward(sub, out, done, lastSeq, most, pack)
	}()

	return out, cleanup, nil
}

func (s *Subscriber) isTooSlow() bool {
	select {
	case <-s.tooSlow:
		return true
	default:
		return false
	}
}

// forward sends live events until the consumer leaves or falls behind. It leaves
// out those at or below the consumer's cursor or replayed already: events stored
// in one transaction are all in the store, and can be replayed, before the first
// of them is broadcast. So a cursor above every event there is gets nothing until
// the stream passes it; subscribeRepos moves such a cursor to the newest event
// first.
//
// Nothing may follow a gap: the consumer would take it for its new cursor, and
// never get what is missing. So after the first event that wasn't sent, only the
// error is.
func forward[T any](s *Subscriber, out chan<- T, done <-chan struct{}, lastSeq int64, most int, pack func([]*Event) T) {
	for !s.isTooSlow() {
		select {
		case evt := <-s.outgoing:
			batch := s.batch(evt, lastSeq, most)
			if len(batch) == 0 {
				continue
			}
			select {
			case out <- pack(batch):
			case <-done:
				return
			case <-s.tooSlow:
			}
		case <-done:
			return
		case <-s.tooSlow:
		}
	}

	// It may be a while until the consumer takes the error. Until then, the
	// events shouldn't be kept for it.
	for len(s.outgoing) > 0 {
		<-s.outgoing
	}
	select {
	case out <- pack([]*Event{{
		Error: &ErrorFrame{
			Error:   ErrConsumerTooSlow,
			Message: "Stream consumer too slow",
		},
	}}):
	case <-done:
	}
}

// batch returns evt and what waits behind it, without those up to lastSeq.
func (s *Subscriber) batch(evt *Event, lastSeq int64, most int) []*Event {
	batch := make([]*Event, 0, min(most, len(s.outgoing)+1))
	for size := 0; ; {
		if seq := evt.Sequence(); seq <= 0 || seq > lastSeq {
			batch = append(batch, evt)
			size += len(evt.Preserialized)
		}
		if len(batch) == most || size >= maxBatchBytes {
			return batch
		}
		select {
		case evt = <-s.outgoing:
		default:
			return batch
		}
	}
}

// rmSubscriber is for a consumer that leaves.
func (em *EventManager) rmSubscriber(sub *Subscriber) {
	em.subsLk.Lock()
	defer em.subsLk.Unlock()

	sub.gone = true
	em.removeLocked(sub)
}

// removeLocked takes sub off the live stream, unless that has been done. subsLk
// is held.
func (em *EventManager) removeLocked(sub *Subscriber) {
	if i := slices.Index(em.subs, sub); i >= 0 {
		em.subs[i] = em.subs[len(em.subs)-1]
		em.subs[len(em.subs)-1] = nil
		em.subs = em.subs[:len(em.subs)-1]
	}
}

// addSubscriber puts sub on the live stream, unless its consumer is gone. It
// returns the number of the newest event broadcast before: sub gets all after it.
func (em *EventManager) addSubscriber(sub *Subscriber) (missed int64, ok bool) {
	em.subsLk.Lock()
	defer em.subsLk.Unlock()

	if sub.gone {
		return 0, false
	}
	em.subs = append(em.subs, sub)
	return em.lastSeq, true
}
