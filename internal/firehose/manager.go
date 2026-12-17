// Portions copied or ported from indigo (MIT); see third_party/indigo/LICENSE.

package firehose

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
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

// Default buffer sizes, as in indigo's EventManager.
const (
	DefaultBufferSize          = 16 << 10
	DefaultCrossoverBufferSize = 512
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
//     stream, then replays again up to the first live event so nothing between
//     the two is lost, and live events already replayed are not sent twice.
type EventManager struct {
	subs   []*Subscriber
	subsLk sync.Mutex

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
		// run playback to get through *most* of the events, getting our
		// current cursor close to realtime
		if err := em.persister.Playback(ctx, *since, func(e *Event) error {
			select {
			case <-done:
				return ErrPlaybackShutdown
			case out <- e:
				seq := e.Sequence()
				if seq > 0 {
					lastSeq = seq
				}
				return nil
			}
		}); err != nil {
			if errors.Is(err, ErrPlaybackShutdown) {
				em.log.Warn("events playback", "err", err)
			} else {
				em.log.Error("events playback", "err", err)
			}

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
		if !gone {
			em.addSubscriber(sub)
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

		first := <-sub.outgoing

		// run playback again to get us to the events that have started
		// buffering
		if err := em.persister.Playback(ctx, lastSeq, func(e *Event) error {
			if e.Sequence() > first.Sequence() {
				return ErrCaughtUp
			}

			select {
			case <-done:
				return ErrPlaybackShutdown
			case out <- e:
				lastSeq = e.Sequence()
				return nil
			}
		}); err != nil {
			if !errors.Is(err, ErrCaughtUp) {
				em.log.Error("events playback", "err", err)
				return
			}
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

func (em *EventManager) addSubscriber(sub *Subscriber) {
	em.subsLk.Lock()
	defer em.subsLk.Unlock()

	em.subs = append(em.subs, sub)
}
