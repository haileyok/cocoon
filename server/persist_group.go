package server

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"runtime"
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
//
// Other small writes can join them: see storeShared.

// How much one transaction stores at most. Then other writers get their turn.
// Variables so tests can make them small.
var (
	groupCommits = 64
	groupBytes   = 1 << 20
	groupTime    = 20 * time.Millisecond
)

// Shared writes get at most one place in sharedPart of a group's, and one byte. Anyone
// can send some of them without an account, and commits shouldn't wait for those.
const sharedPart = 4

// An account whose commit failed has the next ones go alone for a minute. A client can
// make its own fail, for example with a blob that isn't there, and each time a group
// would be stored again. The list has at most aloneMax accounts.
const (
	aloneFor = time.Minute
	aloneMax = 1000
)

// groupCommit is a commit that waits to be stored with its event, or a shared write.
type groupCommit struct {
	ctx context.Context // of the request
	did string          // whose repository it is. "" if shared
	// write may run twice, and on the goroutine of another request. That one goes on
	// when this request's client leaves, so write uses the context that it is given.
	// If it returns errHeadMoved, it has changed nothing.
	write  func(ctx context.Context, tx *db.DB) error
	event  *firehose.Event
	shared bool // it has no event: see storeShared
	size   int  // in bytes, roughly
	since  time.Time

	gone  bool      // the client is, before its turn
	moved bool      // write returned errHeadMoved, so the group goes on without it
	turn  chan bool // true: store the next group. false: err is the outcome
	err   error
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
	if err := c.write(ctx, tx); err != nil || c.shared {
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
	shared  []*groupCommit
	led     bool                 // someone stores a group, and hands over when it's done
	alone   map[string]time.Time // accounts that had a commit fail then

	// Whoever stores a group has these: how many of the next groups giveWay leaves
	// alone, and how many it did the last time.
	skip, skipped int
}

// giveWay lets requests that are ready to go on hand in their commits before a group
// begins. If Go has a single processor, they otherwise don't get to it: whoever stores
// has it, so nobody waits, and each commit has a transaction of its own. With a second
// one they hand them in meanwhile.
//
// The one who gives way comes back after all that is ready to run. If that is mostly
// reads, a commit waits for them and hardly any others come. So this does it again only
// if it was worth it, and otherwise tries after 1, 2, 4 ... groups.
//
// It is for commits that wait for the disk, so that more of them share a sync. Without
// syncs a commit costs little, and giving way brings the writers into step: they then come
// at the same time, meet here and wait for all readers once more before they can answer.
// With 4 writers beside 28 readers their requests took 14% longer.
func (q *groupQueue) giveWay() {
	if runtime.GOMAXPROCS(0) > 1 {
		return
	}
	if q.skip > 0 {
		q.skip--
		return
	}
	before, start := q.length(), time.Now()
	runtime.Gosched()
	came := q.length() - before
	if came >= worthGivingWay && time.Since(start) <= time.Duration(came)*worthWaiting {
		q.skipped = 0
		return
	}
	q.skipped = min(2*q.skipped+1, maxSkipped)
	q.skip = q.skipped
}

// Giving way is worth it if at least so many commits come, and one in so much time.
const worthGivingWay = 3

var worthWaiting = time.Millisecond // a variable for the tests

const maxSkipped = 127

func (q *groupQueue) length() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.waiting) + len(q.shared)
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
	list := q.list(c)
	*list = append(*list, c)
	return false
}

func (q *groupQueue) list(c *groupCommit) *[]*groupCommit {
	if c.shared {
		return &q.shared
	}
	return &q.waiting
}

// leave takes c out if nobody has taken it yet.
func (q *groupQueue) leave(c *groupCommit) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	list := q.list(c)
	i := slices.Index(*list, c)
	if i < 0 {
		return false
	}
	*list = append((*list)[:i:i], (*list)[i+1:]...)
	return true
}

// groupSize is what a group has, and of that what is shared.
type groupSize struct{ n, bytes, shared, sharedBytes int }

func (g *groupSize) add(c *groupCommit) {
	g.n, g.bytes = g.n+1, g.bytes+c.size
	if c.shared {
		g.shared, g.sharedBytes = g.shared+1, g.sharedBytes+c.size
	}
}

func (g *groupSize) hasRoom(c *groupCommit) bool {
	if c.shared && (g.shared >= groupCommits/sharedPart || g.sharedBytes+c.size > groupBytes/sharedPart) {
		return false
	}
	return g.n < groupCommits && g.bytes+c.size <= groupBytes
}

// take returns the next for a group, if one waits that it has room for. Commits go
// first, but for every fourth place. A commit without room ends the group, to be the
// first of the next one.
func (q *groupQueue) take(g *groupSize) *groupCommit {
	q.mu.Lock()
	defer q.mu.Unlock()
	if (g.shared+1)*sharedPart <= g.n+1 && len(q.shared) > 0 && g.hasRoom(q.shared[0]) {
		return pop(&q.shared)
	}
	if len(q.waiting) > 0 {
		if !g.hasRoom(q.waiting[0]) {
			return nil
		}
		return pop(&q.waiting)
	}
	if len(q.shared) > 0 && g.hasRoom(q.shared[0]) {
		return pop(&q.shared)
	}
	return nil
}

func pop(list *[]*groupCommit) *groupCommit {
	c := (*list)[0]
	(*list)[0] = nil
	if *list = (*list)[1:]; len(*list) == 0 {
		*list = nil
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

// handOver lets the first commit that waits store the next group. If the last one, g,
// had no place for a shared write, one that waits longer goes before it: commits that
// go alone would keep it waiting as long as there are any.
func (q *groupQueue) handOver(g *groupSize) {
	q.mu.Lock()
	defer q.mu.Unlock()
	switch {
	case len(q.shared) > 0 && (len(q.waiting) == 0 || g.shared == 0 && q.shared[0].since.Before(q.waiting[0].since)):
		pop(&q.shared).turn <- true
	case len(q.waiting) > 0:
		pop(&q.waiting).turn <- true
	default:
		q.led = false
	}
}

// fail ends the wait of those that waited at that time already.
func (q *groupQueue) fail(at time.Time, err error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, list := range []*[]*groupCommit{&q.waiting, &q.shared} {
		for len(*list) > 0 && !(*list)[0].since.After(at) {
			c := pop(list)
			c.err = err
			c.turn <- false
		}
	}
}

// persistCommit stores a commit and its event, and broadcasts the event. The caller has
// the lock of the repository, which is did's. If ctx ends before the commit has its turn
// in a transaction, it does nothing. After that ctx ending changes nothing.
func (p *DbPersister) persistCommit(ctx context.Context, did string, size int, event *firehose.Event, write func(context.Context, *db.DB) error) error {
	if p.Db.Name() != "sqlite" {
		return p.persistWith(ctx, func(tx *db.DB) error { return write(ctx, tx) }, event)
	}
	return p.storeInGroup(&groupCommit{ctx: ctx, did: did, write: write, event: event, size: size})
}

// storeShared stores a small write that has no event, in one transaction with others and
// with commits. It ends with ctx as persistCommit does. write may run twice, so it sets
// all its results each time. If it fails, its group is stored again. So what a client can
// cause at will isn't an error: then write changes nothing, returns nil and tells its
// request another way.
func (p *DbPersister) storeShared(ctx context.Context, size int, write func(context.Context, *db.DB) error) error {
	if p.Db.Name() != "sqlite" {
		return db.NewDB(p.Db).Transaction(ctx, func(tx *db.DB) error { return write(ctx, tx) })
	}
	return p.storeInGroup(&groupCommit{ctx: ctx, write: write, size: size, shared: true})
}

// storeStatements is storeShared for a single statement, or for some that needn't be
// stored together. PostgreSQL needs no transaction for that.
func (p *DbPersister) storeStatements(ctx context.Context, size int, write func(context.Context, *db.DB) error) error {
	if p.Db.Name() != "sqlite" {
		return write(ctx, db.NewDB(p.Db))
	}
	return p.storeShared(ctx, size, write)
}

// storeStatement is storeStatements for a statement whose result doesn't matter.
func (p *DbPersister) storeStatement(ctx context.Context, query string, args ...any) error {
	size := 0
	for _, arg := range args {
		if b, ok := arg.([]byte); ok {
			size += len(b)
		}
	}
	return p.storeStatements(ctx, size, func(ctx context.Context, tx *db.DB) error {
		_, err := tx.Do(ctx, query, args...)
		return err
	})
}

func (p *DbPersister) storeInGroup(c *groupCommit) error {
	ctx := c.ctx
	c.turn, c.err = make(chan bool, 1), errGroupPanic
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
	group, size := []*groupCommit{first}, groupSize{}
	size.add(first)
	defer func() { // also after a panic
		p.queue.handOver(&size)
		for _, c := range group[1:] {
			c.turn <- false
		}
	}()
	came := time.Now()
	if p.syncs {
		p.queue.giveWay()
	}
	p.Lk.Lock()
	defer p.Lk.Unlock()

	// If a commit fails, it takes the transaction along. Then those before it are stored
	// again, and no new ones; if another one fails now, each of them alone. No commit
	// builds on another: each has an account of its own, whose lock its request holds.
	// Shared writes may, so the order stays. With a savepoint for each they needn't be
	// stored again, but that takes a quarter of the throughput even if none fails.
	began := false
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
					err := c.store(ctx, p, tx)
					if c.moved = errors.Is(err, errHeadMoved); err != nil && !c.moved {
						failed = i
						return nil, err
					}
					if !c.shared && !c.moved {
						events = append(events, c.event)
					}
				}
				if more && time.Since(start) < groupTime {
					if next := p.queue.take(&size); next != nil {
						group, todo, now = append(group, next), append(todo, next), now+1
						size.add(next)
					}
				}
			}
			return events, nil
		})
		if err != nil && !committing && failed >= 0 {
			todo[failed].err = err
			if c := todo[failed]; !c.shared {
				p.queue.failed(c.did)
			}
			todo = slices.Delete(todo, failed, failed+1)
			continue
		}
		for _, c := range todo[:now] {
			if c.err = err; c.gone {
				c.err = c.ctx.Err()
			} else if c.moved {
				c.err = errHeadMoved
			}
		}
		if todo = todo[now:]; !began {
			// Those that waited as long as this one shouldn't do it again, one after
			// the other. Those that came later get as much time.
			p.queue.fail(came, err)
		}
	}
}
