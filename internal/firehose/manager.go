// Portions copied or ported from indigo (MIT); see third_party/indigo/LICENSE.

package firehose

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"time"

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

// slowConsumerErrorTimeout bounds how long the broadcaster waits to queue the
// ConsumerTooSlow frame to a subscriber it is dropping.
var slowConsumerErrorTimeout = 5 * time.Second

// EventManager fans persisted events out to subscribers. Its semantics are
// copied from indigo's events.EventManager:
//
//   - each subscriber has a bufferSize live queue; a subscriber whose queue is
//     full is sent a ConsumerTooSlow error frame (best effort, 5s) and removed;
//   - a subscription with a cursor replays from the store, then joins the live
//     stream, then replays again so nothing between the two is lost, and live
//     events already replayed are not sent twice.
//
// The second replay differs from indigo's. That one starts with the first live
// event, and so what it has to send waits for one. This one starts at once, as
// in the reference PDS, and ends with the last event broadcast before the
// subscription joined.
type EventManager struct {
	// subsLk guards subs and lastSeq, the newest event that was broadcast to
	// them.
	subsLk  sync.Mutex
	subs    []*Subscriber
	lastSeq int64

	bufferSize          int
	crossoverBufferSize int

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
		persister:           persister,
		log:                 slog.Default().With("system", "events"),
	}
	persister.SetEventBroadcaster(em.broadcastEvent)
	return em
}

// Subscriber is one live subscription.
type Subscriber struct {
	outgoing chan *Event

	filter func(*Event) bool

	done chan struct{}

	cleanup func()

	lk        sync.Mutex
	cleanedUp bool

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

	em.subsLk.Lock()
	defer em.subsLk.Unlock()

	if seq := evt.Sequence(); seq > 0 {
		em.lastSeq = seq
	}
	for _, s := range em.subs {
		if s.filter(evt) {
			s.enqueuedCounter.Inc()
			select {
			case s.outgoing <- evt:
			case <-s.done:
			default:
				// filter out all future messages that would be sent to this
				// subscriber, but wait for it to actually be removed by the
				// correct bit of code
				s.filter = func(*Event) bool { return false }

				em.log.Warn("dropping slow consumer due to event overflow", "bufferSize", len(s.outgoing), "ident", s.ident)
				go func(torem *Subscriber) {
					torem.lk.Lock()
					if !torem.cleanedUp {
						select {
						case torem.outgoing <- &Event{
							Error: &ErrorFrame{
								Error:   ErrConsumerTooSlow,
								Message: "Stream consumer too slow",
							},
						}:
						case <-time.After(slowConsumerErrorTimeout):
							em.log.Warn("failed to send error frame to backed up consumer", "ident", torem.ident)
						}
					}
					torem.lk.Unlock()
					torem.cleanup()
				}(s)
			}
			s.broadcastCounter.Inc()
		}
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

// Subscribe returns a channel of events and a cleanup function. With a nil
// since, the channel carries live events only; otherwise it replays every
// stored event after since first.
func (em *EventManager) Subscribe(ctx context.Context, ident string, filter func(*Event) bool, since *int64) (<-chan *Event, func(), error) {
	if filter == nil {
		filter = func(*Event) bool { return true }
	}

	done := make(chan struct{})
	sub := &Subscriber{
		ident:            ident,
		outgoing:         make(chan *Event, em.bufferSize),
		filter:           filter,
		done:             done,
		enqueuedCounter:  eventsEnqueued,
		broadcastCounter: eventsBroadcast,
	}

	sub.cleanup = sync.OnceFunc(func() {
		sub.lk.Lock()
		defer sub.lk.Unlock()
		close(done)
		em.rmSubscriber(sub)
		close(sub.outgoing)
		sub.cleanedUp = true
	})

	if since == nil {
		em.addSubscriber(sub)
		return sub.outgoing, sub.cleanup, nil
	}

	out := make(chan *Event, em.crossoverBufferSize)

	go func() {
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
				case out <- e:
					lastSeq = e.Sequence()
					return nil
				}
			})
			switch {
			case err == nil, errors.Is(err, ErrCaughtUp):
				return true
			case errors.Is(err, ErrPlaybackShutdown):
				em.log.Warn("events playback", "err", err)
			default:
				em.log.Error("events playback", "err", err)
			}
			return false
		}

		// run playback to get through *most* of the events, getting our
		// current cursor close to realtime
		if !replay(math.MaxInt64) {
			// NOTE: not doing em.rmSubscriber(sub) here because it hasn't
			// been added yet
			close(out)
			return
		}

		// now, start buffering events from the live stream, unless the
		// consumer is gone: its queue is closed then, and a send on it would
		// panic and cut the broadcast short for the subscribers after it
		sub.lk.Lock()
		gone := sub.cleanedUp
		var missed int64
		if !gone {
			missed = em.addSubscriber(sub)
		}
		sub.lk.Unlock()
		if gone {
			close(out)
			return
		}

		// ensure that we clean up any return paths from here out, after
		// having added the subscriber. Note that `out` is not
		// `sub.outgoing`, so needs to be closed separately.
		defer func() {
			close(out)
			em.rmSubscriber(sub)
		}()

		// What was broadcast between the replay and joining is only in the
		// store. All later events come live, so don't follow the store any
		// further: they fill the queue, which nobody reads meanwhile.
		if missed > lastSeq && !replay(missed) {
			return
		}

		// now that we are caught up, just copy events from the channel over,
		// except those at or below its cursor or replayed already: events
		// stored in one transaction are all in the store, and can be replayed,
		// before the first of them is broadcast. So a cursor above every event
		// there is gets nothing until the stream passes it; subscribeRepos
		// moves such a cursor to the newest event first.
		for evt := range sub.outgoing {
			if seq := evt.Sequence(); seq > 0 && seq <= lastSeq {
				continue
			}
			select {
			case out <- evt:
			case <-done:
				return
			}
		}
	}()

	return out, sub.cleanup, nil
}

func (em *EventManager) rmSubscriber(sub *Subscriber) {
	em.subsLk.Lock()
	defer em.subsLk.Unlock()

	for i, s := range em.subs {
		if s == sub {
			em.subs[i] = em.subs[len(em.subs)-1]
			em.subs = em.subs[:len(em.subs)-1]
			break
		}
	}
}

// addSubscriber puts sub on the live stream. It returns the number of the
// newest event broadcast before: sub gets all after it.
func (em *EventManager) addSubscriber(sub *Subscriber) int64 {
	em.subsLk.Lock()
	defer em.subsLk.Unlock()

	em.subs = append(em.subs, sub)
	return em.lastSeq
}
