package server

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
)

// On SQLite, commits that are ready at the same time are stored in one transaction,
// so that the disk syncs once for all of them. The request that comes first stores its
// own and those that wait by then. Then it hands over to the first of those that have
// come since. So there is always someone who stores, nobody waits for others to come,
// and it needs no goroutine that could end before the requests do.

// How much one transaction stores at most. Then other writers get their turn.
// Variables so tests can make them small.
var (
	groupCommits = 64
	groupBytes   = 1 << 20
	groupTime    = 20 * time.Millisecond
)

// An account whose commit failed has the next ones go alone for a minute. A client can
// make its own fail, for example with a blob that isn't there, and each time a group
// would be stored again. The list has at most aloneMax accounts.
const (
	aloneFor = time.Minute
	aloneMax = 1000
)

// groupCommit is a commit that waits to be stored with its event.
type groupCommit struct {
	ctx context.Context // of the request
	did string          // whose repository it is
	// write may run twice, and on the goroutine of another request. That one goes on
	// when this request's client leaves, so write uses the context that it is given.
	write func(ctx context.Context, tx *db.DB) error
	event *firehose.Event
	size  int // in bytes, roughly
	since time.Time

	gone bool      // the client is, before its turn
	turn chan bool // true: store the next group. false: err is the outcome
	err  error
}

// errGroupPanic is the outcome for the others if whoever stores the group panics. As
// after a COMMIT that fails, theirs may be stored.
var errGroupPanic = errors.New("the request that stored this commit panicked")

// writePanic is a panic in groupCommit.write, for the goroutine of its request.
type writePanic struct {
	value any
	stack []byte
}

func (p *writePanic) Error() string { return fmt.Sprintf("panic: %v", p.value) }

// store stores c and its event in tx.
func (c *groupCommit) store(ctx context.Context, p *DbPersister, tx *db.DB) (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = &writePanic{v, debug.Stack()}
		}
	}()
	if err := c.write(ctx, tx); err != nil {
		return err
	}
	return p.insertEvent(ctx, tx, c.event)
}

// outcome returns what became of c, or panics if its write did.
func (c *groupCommit) outcome() error {
	if p, ok := errors.AsType[*writePanic](c.err); ok {
		panic(fmt.Sprintf("%v, in a write that began at:\n%s", p.value, p.stack))
	}
	return c.err
}

// groupQueue holds the commits that wait.
type groupQueue struct {
	mu      sync.Mutex
	waiting []*groupCommit
	led     bool                 // someone stores a group, and hands over when it's done
	alone   map[string]time.Time // accounts that had a commit fail then
}

// join adds c, unless nobody stores a group. Then c's request has to.
func (q *groupQueue) join(c *groupCommit) (leads bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if at, ok := q.alone[c.did]; ok && time.Since(at) < aloneFor {
		c.size = groupBytes + 1
	}
	if !q.led {
		q.led = true
		return true
	}
	c.since = time.Now()
	q.waiting = append(q.waiting, c)
	return false
}

// leave takes c out if nobody has taken it yet.
func (q *groupQueue) leave(c *groupCommit) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i, w := range q.waiting {
		if w == c {
			q.waiting = append(q.waiting[:i:i], q.waiting[i+1:]...)
			return true
		}
	}
	return false
}

// take returns the first that waits, unless it has more than size bytes.
func (q *groupQueue) take(size int) *groupCommit {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.waiting) == 0 || q.waiting[0].size > size {
		return nil
	}
	return q.pop()
}

func (q *groupQueue) pop() *groupCommit {
	c := q.waiting[0]
	q.waiting[0] = nil
	if q.waiting = q.waiting[1:]; len(q.waiting) == 0 {
		q.waiting = nil
	}
	return c
}

// failed notes that a commit of did failed.
func (q *groupQueue) failed(did string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.alone) >= aloneMax {
		maps.DeleteFunc(q.alone, func(_ string, at time.Time) bool { return time.Since(at) >= aloneFor })
	}
	for other := range q.alone {
		if len(q.alone) < aloneMax {
			break
		}
		delete(q.alone, other)
	}
	if q.alone == nil {
		q.alone = map[string]time.Time{}
	}
	q.alone[did] = time.Now()
}

// handOver lets the first that waits store the next group.
func (q *groupQueue) handOver() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.waiting) == 0 {
		q.led = false
		return
	}
	q.pop().turn <- true
}

// fail ends the wait of those that waited at that time already.
func (q *groupQueue) fail(at time.Time, err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.waiting) > 0 && !q.waiting[0].since.After(at) {
		c := q.pop()
		c.err = err
		c.turn <- false
	}
}

// persistCommit stores a commit and its event, and broadcasts the event. The caller has
// the lock of the repository, which is did's. If ctx ends before the commit has its turn
// in a transaction, it does nothing. After that ctx ending changes nothing.
func (p *DbPersister) persistCommit(ctx context.Context, did string, size int, event *firehose.Event, write func(context.Context, *db.DB) error) error {
	if p.Db.Name() != "sqlite" {
		return p.persistWith(ctx, func(tx *db.DB) error { return write(ctx, tx) }, event)
	}
	c := &groupCommit{ctx: ctx, did: did, write: write, event: event, size: size, turn: make(chan bool, 1), err: errGroupPanic}
	if !p.queue.join(c) {
		leads := false
		select {
		case leads = <-c.turn:
		case <-ctx.Done():
			if p.queue.leave(c) {
				return ctx.Err()
			}
			leads = <-c.turn
		}
		if !leads {
			return c.outcome()
		}
	}
	p.storeGroup(context.WithoutCancel(ctx), c)
	return c.outcome()
}

// storeGroup stores first, and what waits when it gets to it.
func (p *DbPersister) storeGroup(ctx context.Context, first *groupCommit) {
	group := []*groupCommit{first}
	defer func() { // also after a panic
		p.queue.handOver()
		for _, c := range group[1:] {
			c.turn <- false
		}
	}()
	came := time.Now()
	p.Lk.Lock()
	defer p.Lk.Unlock()

	// If a commit fails, it takes the transaction along. Then those before it are stored
	// again, and no new ones; if another one fails now, each of them alone. None builds
	// on another: each has an account of its own, whose lock its request holds. With a
	// savepoint for each they needn't be, but that takes a quarter of the throughput
	// even if none fails.
	began, size := false, first.size
	todo := group[:1:1]
	for tries := 0; len(todo) > 0; tries++ {
		now, more, failed := len(todo), tries == 0, -1
		if tries > 1 {
			now = 1
		}
		committing, err := p.persistLocked(ctx, func(tx *db.DB) (events []*firehose.Event, err error) {
			began = true
			start := time.Now()
			for i := 0; i < now; i++ {
				c := todo[i]
				if c.gone = c.ctx.Err() != nil; !c.gone {
					if err := c.store(ctx, p, tx); err != nil {
						failed = i
						return nil, err
					}
					events = append(events, c.event)
				}
				if more && len(group) < groupCommits && time.Since(start) < groupTime {
					if next := p.queue.take(groupBytes - size); next != nil {
						group, todo, now = append(group, next), append(todo, next), now+1
						size += next.size
					}
				}
			}
			return events, nil
		})
		if err != nil && !committing && failed >= 0 {
			todo[failed].err = err
			p.queue.failed(todo[failed].did)
			todo = slices.Delete(todo, failed, failed+1)
			continue
		}
		for _, c := range todo[:now] {
			if c.err = err; c.gone {
				c.err = c.ctx.Err()
			}
		}
		if todo = todo[now:]; !began {
			// Those that waited as long as this one shouldn't do it again, one after
			// the other. Those that came later get as much time.
			p.queue.fail(came, err)
		}
	}
}
