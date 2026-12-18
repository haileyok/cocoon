package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net"
	"net/http"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ipfs/go-cid"
	"github.com/jcalabro/atmos/cbor"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/logging"
	"github.com/haileyok/cocoon/models"
)

// groupTest is a persister whose commits each store a row in the table g, with their
// number. It counts transactions and notes the events that were sent.
type groupTest struct {
	t *testing.T
	p *DbPersister
	d *db.DB

	mu    sync.Mutex
	begun int
	found []int // how many waited at each BEGIN
	sent  []*firehose.Event
	calls int // of AfterPersist

	event  func(n int) *firehose.Event
	shared func(n int) bool // whether n is a shared write
	unsent string           // whose event check doesn't expect to be sent

	begin, commit error  // what BEGIN and COMMIT report. A COMMIT that fails takes effect
	beginning     func() // runs before a BEGIN reports that
}

type groupTestPool struct {
	gorm.ConnPool
	g *groupTest
}

func (p groupTestPool) BeginTx(ctx context.Context, opts *sql.TxOptions) (gorm.ConnPool, error) {
	p.g.mu.Lock()
	p.g.begun++
	p.g.p.queue.mu.Lock()
	p.g.found = append(p.g.found, len(p.g.p.queue.waiting)+len(p.g.p.queue.shared))
	p.g.p.queue.mu.Unlock()
	failure, beginning := p.g.begin, p.g.beginning
	p.g.mu.Unlock()
	if failure != nil {
		if beginning != nil {
			beginning()
		}
		return nil, failure
	}
	tx, err := p.ConnPool.(gorm.ConnPoolBeginner).BeginTx(ctx, opts)
	return &groupTestTx{tx, p.g}, err
}

type groupTestTx struct {
	gorm.ConnPool
	g *groupTest
}

func (t *groupTestTx) Commit() error {
	if err := t.ConnPool.(gorm.TxCommitter).Commit(); err != nil {
		return err
	}
	return t.g.commit
}

func (t *groupTestTx) Rollback() error { return t.ConnPool.(gorm.TxCommitter).Rollback() }

// noGroupTime lets a group take more for as long as there is room: on a slow machine it
// would end after groupTime with fewer than the test counts on. It comes before the test's
// server, which has to stop before the limit is back.
func noGroupTime(t *testing.T) {
	limit := groupTime
	t.Cleanup(func() { groupTime = limit })
	groupTime = time.Hour
}

// newGroupTest leaves the limits on a group to the test, but for the time: store holds
// a transaction open until everyone waits.
func newGroupTest(t *testing.T) *groupTest {
	t.Helper()
	commits, bytes := groupCommits, groupBytes
	t.Cleanup(func() { groupCommits, groupBytes = commits, bytes })
	noGroupTime(t)
	s := newTestServer(t)
	p, err := NewDbPersister(s.db.Client(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	g := &groupTest{t: t, p: p, d: s.db, event: numbered, shared: func(int) bool { return false }}
	if err := s.db.Exec(t.Context(), "CREATE TABLE g (n INTEGER PRIMARY KEY CHECK (n < 1000))", nil).Error; err != nil {
		t.Fatal(err)
	}
	p.Db = p.Db.Session(&gorm.Session{NewDB: true})
	p.Db.Statement.ConnPool = groupTestPool{p.Db.Statement.ConnPool, g}
	p.SetEventBroadcaster(func(e *firehose.Event) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.sent = append(g.sent, e)
	})
	p.AfterPersist = func() { g.calls++ }
	return g
}

func (g *groupTest) insert(n int) func(context.Context, *db.DB) error {
	return func(ctx context.Context, tx *db.DB) error {
		_, err := tx.Do(ctx, "INSERT INTO g VALUES (?)", n)
		return err
	}
}

func numbered(n int) *firehose.Event { return identityEvent(fmt.Sprintf("did:plc:%d", n), "x.test") }

func (g *groupTest) storeOne(ctx context.Context, n int, write func(context.Context, *db.DB) error) error {
	if g.shared(n) {
		size := 100
		if n >= 200 {
			size = 500
		}
		return g.p.storeShared(ctx, size, write)
	}
	return g.p.persistCommit(ctx, fmt.Sprint(n), 100, g.event(n), write)
}

// store starts a commit for each of ns while another one is being stored, so that they
// wait, in this order. finish lets that one go on and returns what became of each.
func (g *groupTest) store(ns []int, write func(n int) func(context.Context, *db.DB) error, ctx func(n int) context.Context) (finish func() []error) {
	g.t.Helper()
	started, goOn := make(chan struct{}), make(chan struct{})
	start := sync.OnceFunc(func() { close(started) }) // the write may run twice
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := g.p.persistCommit(g.t.Context(), fmt.Sprint(0), 1, numbered(0), func(ctx context.Context, tx *db.DB) error {
			start()
			<-goOn
			return g.insert(0)(ctx, tx)
		}); err != nil && g.commit == nil {
			g.t.Errorf("the commit before: %v", err)
		}
	})
	<-started
	errs := make([]error, len(ns))
	for i, n := range ns {
		wg.Go(func() {
			defer func() {
				if v := recover(); v != nil {
					errs[i] = fmt.Errorf("panicked: %v", v)
				}
			}()
			errs[i] = g.storeOne(ctx(n), n, write(n))
		})
		for waiting := 0; waiting <= i; time.Sleep(100 * time.Microsecond) {
			g.p.queue.mu.Lock()
			waiting = len(g.p.queue.waiting) + len(g.p.queue.shared)
			g.p.queue.mu.Unlock()
		}
	}
	return func() []error {
		close(goOn)
		wg.Wait()
		return errs
	}
}

// check looks at the rows and events that are there, and that nobody is left waiting.
func (g *groupTest) check(want ...int) {
	g.t.Helper()
	var rows []int
	if err := g.d.Raw(g.t.Context(), "SELECT n FROM g ORDER BY n", nil).Scan(&rows).Error; err != nil {
		g.t.Fatal(err)
	}
	if sorted := slices.Sorted(slices.Values(want)); !slices.Equal(rows, sorted) {
		g.t.Errorf("stored %v, want %v", rows, sorted)
	}
	var dids []string
	for _, n := range want {
		if !g.shared(n) {
			dids = append(dids, fmt.Sprintf("did:plc:%d", n))
		}
	}
	var stored, sent []string
	var last int64
	if err := g.p.Playback(g.t.Context(), 0, func(e *firehose.Event) error {
		if last != 0 && e.Sequence() != last+1 {
			g.t.Errorf("event %d comes after %d", e.Sequence(), last)
		}
		last = e.Sequence()
		stored = append(stored, e.RepoIdentity.DID)
		return nil
	}); err != nil {
		g.t.Fatal(err)
	}
	for i, e := range g.sent {
		if i > 0 && e.Sequence() <= g.sent[i-1].Sequence() {
			g.t.Errorf("sent %d after %d", e.Sequence(), g.sent[i-1].Sequence())
		}
		sent = append(sent, e.RepoIdentity.DID)
	}
	expected := slices.DeleteFunc(slices.Clone(dids), func(did string) bool { return did == g.unsent })
	if !slices.Equal(stored, dids) || !slices.Equal(sent, expected) {
		g.t.Errorf("events of %v, stored %v, sent %v", dids, stored, sent)
	}
	if last != g.p.Seq || last != g.p.sentSeq {
		g.t.Errorf("the last event is %d, and the persister is at %d and %d", last, g.p.Seq, g.p.sentSeq)
	}
	if q := &g.p.queue; q.led || len(q.waiting)+len(q.shared) > 0 {
		g.t.Errorf("someone leads: %v, and %d and %d wait", q.led, len(q.waiting), len(q.shared))
	}
	if !g.p.Lk.TryLock() {
		g.t.Fatal("the numbering lock is held")
	}
	g.p.Lk.Unlock()
}

func upTo(n int) (all []int) {
	for i := range n {
		all = append(all, i+1)
	}
	return all
}

func (g *groupTest) context(int) context.Context { return g.t.Context() }

// Commits that wait are stored in one transaction, in the order they came.
func TestCommitsWaitingAreStoredTogether(t *testing.T) {
	g := newGroupTest(t)
	errs := g.store(upTo(20), g.insert, g.context)()
	if err := errors.Join(errs...); err != nil {
		t.Error(err)
	}
	g.check(slices.Insert(upTo(20), 0, 0)...)
	// They wait before the first has looked for more, so it takes them along.
	if g.begun != 1 || g.calls != 1 {
		t.Errorf("%d transactions, and %d calls of AfterPersist", g.begun, g.calls)
	}
	if err := g.p.persistCommit(t.Context(), fmt.Sprint(21), 1, numbered(21), g.insert(21)); err != nil {
		t.Error(err)
	}
	g.check(slices.Insert(upTo(21), 0, 0)...)
}

// If giving way brings nobody, or takes long, only every 128th group still tries it: a
// commit beside many reads would wait for them each time. Once it brings some, each group
// does it again.
func TestGivingWayOnlyWhileItIsWorthIt(t *testing.T) {
	defer func(limit time.Duration) { worthWaiting = limit }(worthWaiting)
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	q := &groupQueue{led: true}
	gaveWay := func(groups, joining int, wait time.Duration) (n int) {
		worthWaiting = wait
		for range groups {
			var others atomic.Bool
			var wg sync.WaitGroup
			for range joining {
				wg.Go(func() { q.join(&groupCommit{}) })
			}
			wg.Go(func() { others.Store(true) })
			q.giveWay()
			if others.Load() {
				n++
			}
			wg.Wait()
		}
		return n
	}
	for _, c := range []struct {
		name     string
		joining  int
		wait     time.Duration
		min, max int
	}{
		{"nobody comes", 0, time.Hour, 7, 20}, // 0, 2, 6, 14, 30, 62, 126, 254, 382 ...
		{"hardly anybody comes", worthGivingWay - 1, time.Hour, 5, 15},
		{"they come slowly", worthGivingWay, 0, 5, 15},
		{"some come", worthGivingWay, time.Hour, 700, 1000}, // the first after 127 at most
	} {
		if n := gaveWay(1000, c.joining, c.wait); n < c.min || n > c.max {
			t.Errorf("%s: gave way before %d of 1000 groups, want %d to %d", c.name, n, c.min, c.max)
		}
	}
}

func TestGivingWayWithOneProcessorOnly(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(0))
	for processors, want := range map[int]bool{1: true, 2: false, 12: false} {
		runtime.GOMAXPROCS(processors)
		q := &groupQueue{led: true}
		q.giveWay()
		if gave := q.skipped > 0; gave != want { // nobody came, so it would skip the next one
			t.Errorf("%d processors: gave way: %v, want %v", processors, gave, want)
		}
	}
}

func TestGivingWayWithSyncsOnly(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	for _, full := range []bool{false, true} {
		gdb, err := gorm.Open(SQLiteDialector(filepath.Join(t.TempDir(), "a.db"), full), &gorm.Config{})
		if err != nil {
			t.Fatal(err)
		}
		conn, err := gdb.DB()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		p, err := NewDbPersister(gdb, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if err := p.persistCommit(t.Context(), "did:plc:1", 1, numbered(1), func(context.Context, *db.DB) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if gave := p.queue.skipped > 0; gave != full { // nobody came, so it would skip the next one
			t.Errorf("synchronous=FULL %v: gave way: %v", full, gave)
		}
	}
}

// With one processor whoever stores first gives way to the others that are ready, so that
// they are stored with it.
func TestCommitsReadyAtOnceAreStoredTogether(t *testing.T) {
	const clients, rounds = 8, 20
	g := newGroupTest(t)
	g.p.syncs = true
	defer func(limit time.Duration) { worthWaiting = limit }(worthWaiting)
	worthWaiting = time.Hour
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	together := 0
	for round := range rounds {
		g.found = nil
		var wg sync.WaitGroup
		for i := range clients {
			n := 1 + round*clients + i
			wg.Go(func() {
				if err := g.storeOne(t.Context(), n, g.insert(n)); err != nil {
					t.Errorf("%d: %v", n, err)
				}
			})
		}
		wg.Wait()
		if g.found[0] == clients-1 {
			together++
		}
	}
	// Go's scheduler now and then takes who gave way before the others.
	if together < rounds/2 {
		t.Errorf("all %d waited in %d of %d rounds", clients, together, rounds)
	}
}

// One that fails, fails alone, whatever it had written before.
func TestCommitFailsAlone(t *testing.T) {
	failure := errors.New("no such blob")
	for name, bad := range map[string]struct {
		write func(ctx context.Context, tx *db.DB) error
		want  string
	}{
		"error": {func(context.Context, *db.DB) error { return failure }, failure.Error()},
		"constraint": {func(ctx context.Context, tx *db.DB) error {
			_, err := tx.Do(ctx, "INSERT INTO g VALUES (1000)")
			return err
		}, "CHECK constraint failed"},
		"panic": {func(context.Context, *db.DB) error { panic("a bug") }, "panicked: a bug"},
		"another rolls back": {func(ctx context.Context, tx *db.DB) error {
			_, err := tx.Do(ctx, "INSERT OR ROLLBACK INTO g VALUES (1000)")
			return err
		}, "CHECK constraint failed"},
	} {
		for _, at := range []int{1, 4, 7} {
			t.Run(fmt.Sprintf("%s at %d", name, at), func(t *testing.T) {
				g := newGroupTest(t)
				errs := g.store(upTo(7), func(n int) func(context.Context, *db.DB) error {
					if n != at {
						return g.insert(n)
					}
					return func(ctx context.Context, tx *db.DB) error {
						if err := g.insert(n)(ctx, tx); err != nil {
							return err
						}
						return bad.write(ctx, tx)
					}
				}, g.context)()
				for i, err := range errs {
					if i+1 != at && err != nil {
						t.Errorf("commit %d: %v", i+1, err)
					} else if i+1 == at && (err == nil || !strings.Contains(err.Error(), bad.want)) {
						t.Errorf("the bad commit: %v", err)
					}
				}
				g.check(slices.DeleteFunc(slices.Insert(upTo(7), 0, 0), func(n int) bool { return n == at })...)
				want := 2 // with it, and those before it again
				if at < 7 {
					want++ // the rest
				}
				if g.begun != want {
					t.Errorf("%d transactions, want %d", g.begun, want)
				}
				if name == "error" && !errors.Is(errs[at-1], failure) {
					t.Errorf("the bad commit has another error: %v", errs[at-1])
				}
			})
		}
	}
}

// If another one fails when a group is stored again, each of them goes alone. So a group
// is stored three times at most.
func TestCommitGroupFailsAgain(t *testing.T) {
	g := newGroupTest(t)
	groupCommits = 9 // 0 to 8
	runs := map[int]int{}
	failsAt := map[int]int{8: 1, 5: 2, 3: 3, 6: 2} // in which run. The second attempt ends before 6
	for i, err := range g.store(upTo(8), func(n int) func(context.Context, *db.DB) error {
		return func(ctx context.Context, tx *db.DB) error {
			if err := g.insert(n)(ctx, tx); err != nil {
				return err
			}
			if runs[n]++; runs[n] == failsAt[n] {
				return fmt.Errorf("fails in run %d", runs[n])
			}
			return nil
		}
	}, g.context)() {
		want := ""
		if run := failsAt[i+1]; run > 0 {
			want = fmt.Sprintf("fails in run %d", run)
		}
		if got := errText(err); got != want {
			t.Errorf("commit %d: %q, want %q", i+1, got, want)
		}
	}
	g.check(0, 1, 2, 4, 7)
	if want := 1 + 1 + 7; g.begun != want {
		t.Errorf("%d transactions, want %d", g.begun, want)
	}
	for n, times := range runs {
		if times > 3 {
			t.Errorf("commit %d was stored %d times", n, times)
		}
	}
}

// After a failure an account's commits go alone, and only that account's. The list of
// such accounts stays short, whoever fails.
func TestAccountsWithFailedCommitsGoAlone(t *testing.T) {
	g := newGroupTest(t)
	failure := errors.New("no such blob")
	if err := g.p.persistCommit(t.Context(), "3", 1, numbered(3), func(context.Context, *db.DB) error { return failure }); !errors.Is(err, failure) {
		t.Errorf("the bad commit: %v", err)
	}
	store := func(want int) {
		t.Helper()
		g.begun = 0
		if err := errors.Join(g.store(upTo(6), g.insert, g.context)()...); err != nil {
			t.Error(err)
		}
		if g.begun != want {
			t.Errorf("%d transactions, want %d", g.begun, want)
		}
		if _, err := g.d.Do(t.Context(), "DELETE FROM g"); err != nil {
			t.Fatal(err)
		}
	}
	store(3) // 0 to 2, 3, 4 to 6
	g.p.queue.alone["3"] = time.Now().Add(-aloneFor)
	store(1)

	for n := range 3 * aloneMax {
		g.p.queue.failed(fmt.Sprint("did:plc:", n))
	}
	if n := len(g.p.queue.alone); n != aloneMax {
		t.Errorf("the list has %d accounts", n)
	}
	if _, ok := g.p.queue.alone[fmt.Sprint("did:plc:", 3*aloneMax-1)]; !ok {
		t.Error("the newest isn't on it")
	}
}

// A client that leaves takes its commit along, unless its turn has come. Then it is
// stored, and so are the others.
func TestCommitOfClientThatLeaves(t *testing.T) {
	g := newGroupTest(t)
	waits, leave := context.WithCancel(t.Context())
	stored, leaveLater := context.WithCancel(t.Context())
	leads, leaveFirst := context.WithCancel(t.Context())
	defer leaveFirst()
	finish := g.store(upTo(5), func(n int) func(context.Context, *db.DB) error {
		return func(ctx context.Context, tx *db.DB) error {
			if n == 2 {
				t.Error("stores the commit of a client that left before")
			} else if n == 4 {
				leaveLater()
				time.Sleep(10 * time.Millisecond)
			}
			return g.insert(n)(ctx, tx)
		}
	}, func(n int) context.Context {
		return map[int]context.Context{1: t.Context(), 2: waits, 3: t.Context(), 4: stored, 5: t.Context()}[n]
	})
	leave()
	for { // until it has taken its commit out
		g.p.queue.mu.Lock()
		n := len(g.p.queue.waiting)
		g.p.queue.mu.Unlock()
		if n == 4 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	for i, err := range finish() {
		if want := map[int]error{1: context.Canceled}[i]; !errors.Is(err, want) || want == nil && err != nil {
			t.Errorf("commit %d: %v, want %v", i+1, err, want)
		}
	}
	g.check(0, 1, 3, 4, 5)

	// The one that stores is alone, and its client leaves meanwhile.
	if err := g.p.persistCommit(leads, fmt.Sprint(6), 1, numbered(6), func(ctx context.Context, tx *db.DB) error {
		leaveFirst()
		time.Sleep(10 * time.Millisecond)
		return g.insert(6)(ctx, tx)
	}); err != nil {
		t.Error(err)
	}
	g.check(0, 1, 3, 4, 5, 6)
}

// Whoever stores waits for the write lock first. If its own client leaves meanwhile, it
// stores only what the others have.
func TestCommitOfClientThatLeavesBeforeItsTurn(t *testing.T) {
	g := newGroupTest(t)
	tx, err := g.d.Client().Statement.ConnPool.(gorm.ConnPoolBeginner).BeginTx(t.Context(), nil) // another writer
	if err != nil {
		t.Fatal(err)
	}
	ctx, leave := context.WithCancel(t.Context())
	first, second := make(chan error, 1), make(chan error, 1)
	store := func(ctx context.Context, n int, err chan<- error) {
		err <- g.p.persistCommit(ctx, fmt.Sprint(n), 1, numbered(n), func(ctx context.Context, tx *db.DB) error {
			if n == 1 {
				t.Error("stores the commit of a client that left before")
			}
			return g.insert(n)(ctx, tx)
		})
	}
	wait := func(until func(q *groupQueue) bool) {
		for {
			g.p.queue.mu.Lock()
			ok := until(&g.p.queue)
			g.p.queue.mu.Unlock()
			if ok {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}
	go store(ctx, 1, first)
	wait(func(q *groupQueue) bool { return q.led })
	go store(t.Context(), 2, second)
	wait(func(q *groupQueue) bool { return len(q.waiting) == 1 })
	leave()
	if err := tx.(gorm.TxCommitter).Rollback(); err != nil {
		t.Fatal(err)
	}
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Errorf("the client that left hears %v", err)
	}
	if err := <-second; err != nil {
		t.Error(err)
	}
	g.check(2)
}

// A transaction ends at each of the limits, and the first that didn't fit stores the
// next.
func TestCommitGroupLimits(t *testing.T) {
	for name, c := range map[string]struct {
		commits, bytes int
		time           time.Duration
		begun          int
	}{
		"none":           {100, 1 << 20, time.Hour, 1},
		"commits":        {4, 1 << 20, time.Hour, 4}, // 13 of them
		"bytes":          {100, 350, time.Hour, 4},   // 1 and 3 times 100, 3 times 3, or 3 and one
		"larger than it": {100, 50, time.Hour, 13},   // each alone
		"time":           {100, 1 << 20, 0, 13},      // the same
	} {
		t.Run(name, func(t *testing.T) {
			g := newGroupTest(t)
			groupCommits, groupBytes, groupTime = c.commits, c.bytes, c.time
			if err := errors.Join(g.store(upTo(12), g.insert, g.context)()...); err != nil {
				t.Error(err)
			}
			g.check(slices.Insert(upTo(12), 0, 0)...)
			if g.begun != c.begun {
				t.Errorf("%d transactions, want %d", g.begun, c.begun)
			}
		})
	}
}

// If no transaction can begin, all that wait hear it at once: they would wait for the
// same, one after the other.
func TestCommitGroupWithoutTransaction(t *testing.T) {
	g := newGroupTest(t)
	finish := g.store(upTo(9), g.insert, g.context)
	groupCommits = 4 // 0 to 3, then 4 begins another one
	g.mu.Lock()
	g.begin = db.ErrWriteWait
	g.mu.Unlock()
	for i, err := range finish() {
		if (i+1 >= 4) != errors.Is(err, db.ErrWriteWait) {
			t.Errorf("commit %d: %v", i+1, err)
		}
	}
	if g.begun != 2 {
		t.Errorf("tried to begin %d transactions", g.begun)
	}
	g.begin = nil
	g.check(0, 1, 2, 3)
}

// One that comes while the other waits in vain gets the whole time for itself.
func TestCommitThatComesDuringFailedBegin(t *testing.T) {
	g := newGroupTest(t)
	late := make(chan error, 1)
	g.begin = db.ErrWriteWait
	g.beginning = func() {
		go func() { late <- g.p.persistCommit(t.Context(), fmt.Sprint(2), 1, numbered(2), g.insert(2)) }()
		for waiting := 0; waiting == 0; time.Sleep(100 * time.Microsecond) {
			g.p.queue.mu.Lock()
			waiting = len(g.p.queue.waiting)
			g.p.queue.mu.Unlock()
		}
		g.mu.Lock()
		g.begin = nil
		g.mu.Unlock()
	}
	if err := g.p.persistCommit(t.Context(), fmt.Sprint(1), 1, numbered(1), g.insert(1)); !errors.Is(err, db.ErrWriteWait) {
		t.Errorf("the first commit: %v", err)
	}
	if err := <-late; err != nil {
		t.Errorf("the one that came later: %v", err)
	}
	g.check(2)
}

// If a COMMIT fails it isn't repeated. All hear of it, and events that are stored are
// sent all the same.
func TestCommitGroupWhoseCommitFails(t *testing.T) {
	lost := errors.New("disk I/O error")
	g := newGroupTest(t)
	g.commit = lost
	for i, err := range g.store(upTo(5), g.insert, g.context)() {
		if !errors.Is(err, lost) {
			t.Errorf("commit %d: %v", i+1, err)
		}
	}
	if g.begun != 1 {
		t.Errorf("%d transactions", g.begun)
	}
	g.check(0, 1, 2, 3, 4, 5)
}

// Events that another process has stored come first.
func TestCommitGroupAfterOtherProcess(t *testing.T) {
	g := newGroupTest(t)
	other, err := NewDbPersister(g.d.Client(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for n := range 2 {
		if err := other.Persist(t.Context(), numbered(100+n)); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(g.store(upTo(3), g.insert, g.context)()...); err != nil {
		t.Error(err)
	}
	if _, err := g.d.Do(t.Context(), "INSERT INTO g VALUES (100), (101)"); err != nil {
		t.Fatal(err)
	}
	g.check(100, 101, 0, 1, 2, 3)
}

// Two servers store in one database at the same time. No event gets a number twice, and
// both send all of them, in order.
func TestCommitGroupsOfTwoServers(t *testing.T) {
	g := newGroupTest(t)
	var file string
	if err := g.d.Raw(t.Context(), "SELECT file FROM pragma_database_list WHERE name = 'main'", nil).Scan(&file).Error; err != nil {
		t.Fatal(err)
	}
	gdb, err := gorm.Open(SQLiteDialector(file, false), &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := gdb.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	other, err := NewDbPersister(gdb, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var sentByOther []*firehose.Event
	other.SetEventBroadcaster(func(e *firehose.Event) { sentByOther = append(sentByOther, e) })

	if _, err := g.d.Do(t.Context(), "CREATE TABLE both (n INTEGER PRIMARY KEY)"); err != nil {
		t.Fatal(err)
	}
	// They go on until both have had their turn often enough. On a busy machine one can be
	// done with any number of commits before the other gets the processor.
	const clients, each, enough = 10, 30, 10
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	var mu sync.Mutex
	turns, last, want := 0, -1, map[string]bool{}
	tookTurns := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return turns >= enough
	}
	var wg sync.WaitGroup
	for i, p := range []*DbPersister{g.p, other} {
		for client := range clients {
			wg.Go(func() {
				rnd := rand.New(rand.NewPCG(uint64(i), uint64(client)))
				for j := 0; ctx.Err() == nil && (j < each || !tookTurns()); j++ {
					// SQLite sleeps while it waits for another process. Without
					// breaks one server would be done before the other begins.
					time.Sleep(time.Duration(rnd.IntN(10)) * time.Millisecond)
					n := 2*clients*j + i*clients + client
					err := p.persistCommit(ctx, fmt.Sprint(n), 1, numbered(n), func(ctx context.Context, tx *db.DB) error {
						if _, err := tx.Do(ctx, "INSERT INTO both VALUES (?)", n); err != nil {
							return err
						}
						mu.Lock() // SQLite lets only one of them write, so this is the order that they store in
						defer mu.Unlock()
						if i != last {
							turns, last = turns+1, i
						}
						return nil
					})
					if err != nil {
						t.Errorf("commit %d: %v", n, err)
						continue
					}
					mu.Lock()
					want[fmt.Sprintf("did:plc:%d", n)] = true
					mu.Unlock()
				}
			})
		}
	}
	wg.Wait()
	if turns < enough {
		t.Fatalf("in two minutes the servers took turns only %d times, with %d commits", turns, len(want))
	}
	for name, p := range map[string]*DbPersister{"one": g.p, "other": other} {
		if err := p.catchUp(t.Context()); err != nil { // as every second
			t.Fatal(err)
		}
		sent := g.sent
		if p == other {
			sent = sentByOther
		}
		seen := map[string]bool{}
		for i, e := range sent {
			if i > 0 && e.Sequence() != sent[i-1].Sequence()+1 {
				t.Errorf("the %s server sent %d after %d", name, e.Sequence(), sent[i-1].Sequence())
			}
			seen[e.RepoIdentity.DID] = true
		}
		if len(sent) != len(want) || !maps.Equal(seen, want) {
			t.Errorf("the %s server sent %d events of %d commits, and there are %d", name, len(sent), len(seen), len(want))
		}
	}
	var stored int
	if err := g.d.Raw(t.Context(), "SELECT COUNT(*) FROM both", nil).Scan(&stored).Error; err != nil || stored != len(want) {
		t.Errorf("%d commits are stored, %v, want %d", stored, err, len(want))
	}
	t.Logf("%d commits, one server's in %d transactions; the servers took turns %d times", stored, g.begun, turns)
}

// A bug in what happens after the COMMIT stops the request that ran into it, and
// nobody else: the others hear of an error, and the next commit is stored.
func TestPanicOfWhoStoresAGroup(t *testing.T) {
	g := newGroupTest(t)
	send, panicked := g.p.Broadcast, false
	g.p.SetEventBroadcaster(func(e *firehose.Event) {
		if e.RepoIdentity.DID == "did:plc:5" && !panicked {
			panicked = true
			panic("a bug")
		}
		send(e)
	})
	groupCommits = 4
	for i, err := range g.store(upTo(8), g.insert, g.context)() {
		want := ""
		switch i + 1 {
		case 4:
			want = "panicked: a bug"
		case 5, 6, 7:
			want = errGroupPanic.Error()
		}
		if got := errText(err); got != want {
			t.Errorf("commit %d: %q, want %q", i+1, got, want)
		}
	}
	if err := g.p.persistCommit(t.Context(), fmt.Sprint(9), 1, numbered(9), g.insert(9)); err != nil {
		t.Error(err)
	}
	g.unsent = "did:plc:5"
	g.check(0, 1, 2, 3, 4, 5, 6, 7, 8, 9)
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// Clients leave at any time, some commits fail or panic, and some transactions can't
// begin. Everyone hears what became of his commit, and nobody is left waiting.
func TestCommitGroupsUnderRandomFailures(t *testing.T) {
	g := newGroupTest(t)
	groupCommits, groupTime = 5, time.Millisecond
	g.shared = func(n int) bool { return n%4 == 0 }
	bad := errors.New("a bad commit")
	const clients, each = 24, 60
	var mu sync.Mutex
	stored, outcomes := map[int]bool{}, map[string]int{}
	var wg sync.WaitGroup
	for client := range clients {
		wg.Go(func() {
			rnd := rand.New(rand.NewPCG(uint64(client), 1))
			for i := range each {
				n := 1 + client*each + i // g takes those below 1000. The others fail
				ctx, cancel := context.WithCancel(t.Context())
				leave, fate := time.Duration(rnd.IntN(3000))*time.Microsecond, rnd.IntN(20)
				if rnd.IntN(2) == 0 {
					time.AfterFunc(leave, cancel)
				} else if rnd.IntN(10) == 0 {
					cancel()
				}
				err := func() (err error) {
					defer func() {
						if v := recover(); v != nil {
							err = errors.New("panicked")
						}
					}()
					return g.storeOne(ctx, n, func(ctx context.Context, tx *db.DB) error {
						if err := g.insert(n)(ctx, tx); err != nil {
							return err
						}
						switch fate {
						case 0:
							return bad
						case 1:
							panic("a bug")
						}
						return nil
					})
				}()
				cancel()
				kind := "stored"
				switch {
				case err == nil && (fate < 2 || n >= 1000):
					kind = "stored although it's bad"
				case err == nil:
				case errors.Is(err, context.Canceled):
					kind = "left"
				case errors.Is(err, bad) && fate == 0, err.Error() == "panicked" && fate == 1, n >= 1000 && strings.Contains(err.Error(), "CHECK"):
					kind = "failed"
				default:
					kind = err.Error()
				}
				mu.Lock()
				outcomes[kind]++
				if err == nil {
					stored[n] = true
				}
				mu.Unlock()
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatalf("someone still waits: %v", outcomes)
	}
	t.Logf("%v in %d transactions", outcomes, g.begun)
	if len(outcomes) != 3 || outcomes["stored"] == 0 || outcomes["left"] == 0 || outcomes["failed"] == 0 {
		t.Errorf("outcomes: %v", outcomes)
	}
	var want []int // in the order in which they were sent
	for _, e := range g.sent {
		var n int
		if _, err := fmt.Sscanf(e.RepoIdentity.DID, "did:plc:%d", &n); err != nil {
			t.Fatal(err)
		}
		if !stored[n] {
			t.Errorf("sent %d, which wasn't stored for its client", n)
		}
		want = append(want, n)
	}
	for n := range stored {
		if g.shared(n) {
			want = append(want, n)
		}
	}
	if len(want) != len(stored) {
		t.Errorf("sent or shared %d, and %d clients heard that theirs is stored", len(want), len(stored))
	}
	g.check(want...)
}

// A commit whose event panics fails alone, too.
func TestCommitWhoseEventPanics(t *testing.T) {
	for _, at := range []int{4, 6} { // the one that stores, and another one
		g := newGroupTest(t)
		groupCommits = 4 // 0 to 3, 4 to 7, and 8
		g.event = func(n int) *firehose.Event {
			if n == at {
				return nil // which can't get a number
			}
			return numbered(n)
		}
		for i, err := range g.store(upTo(8), g.insert, g.context)() {
			if got := errText(err); (i+1 == at) != strings.HasPrefix(got, "panicked: ") || i+1 != at && got != "" {
				t.Errorf("%d is to panic, and commit %d: %q", at, i+1, got)
			}
		}
		g.check(slices.DeleteFunc(slices.Insert(upTo(8), 0, 0), func(n int) bool { return n == at })...)
		if _, err := g.d.Do(t.Context(), "INSERT INTO g VALUES (9)"); err != nil { // has no event
			t.Errorf("the next write: %v", err)
		}
	}
}

// An event that can't be stored fails its commit, and no other.
func TestCommitWhoseEventFails(t *testing.T) {
	g := newGroupTest(t)
	g.event = func(n int) *firehose.Event {
		if n == 2 {
			return &firehose.Event{}
		}
		return numbered(n)
	}
	for i, err := range g.store(upTo(4), g.insert, g.context)() {
		if (i+1 == 2) != (err != nil) {
			t.Errorf("commit %d: %v", i+1, err)
		}
	}
	g.check(0, 1, 3, 4)
}

// Accounts that write at the same time have the same repositories afterwards as when
// each write came alone, and the firehose has each account's commits in order.
func TestCommitGroupsStoreWhatSingleCommitsDo(t *testing.T) {
	const accounts, steps, keys = 12, 40, 9
	noGroupTime(t)
	type server struct {
		s    *Server
		dids []string
	}
	start := func() server {
		s := newTestServer(t)
		s.evtman = s.newTestEvtman(t)
		s.repoman = NewRepoMan(s)
		out := server{s: s}
		for i := range accounts {
			acct := s.createTestAccount(t, fmt.Sprintf("a%d.pds.test", i))
			s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
			for b := range 3 {
				uploadTestBlob(t, s, acct, fmt.Sprintf("blob %d", b))
			}
			out.dids = append(out.dids, acct.Did)
		}
		return out
	}
	history := func(account int) (writes [][]Op) {
		rnd := rand.New(rand.NewPCG(uint64(account), 7))
		there := map[string]bool{}
		var keep []Op // a blob goes with the last record that names it
		for b := range 3 {
			_, r := blobRecord(t, fmt.Sprintf("blob %d", b))
			keep = append(keep, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr(fmt.Sprint("keep", b)), Record: &r})
		}
		writes = append(writes, keep)
		for len(writes) < steps {
			var ops []Op
			for _, k := range rnd.Perm(keys)[:1+rnd.IntN(3)] {
				key := fmt.Sprint("k", k)
				rec := rmPostRecord(fmt.Sprint("text ", rnd.IntN(4))) // often the same as another's
				if b := rnd.IntN(6); b < 3 {
					_, r := blobRecord(t, fmt.Sprintf("blob %d", b))
					rec = &r
				}
				op := Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: &key, Record: rec}
				if there[key] {
					if op.Type = OpTypeUpdate; rnd.IntN(3) == 0 {
						op.Type, op.Record = OpTypeDelete, nil
					}
				}
				there[key] = op.Type != OpTypeDelete
				ops = append(ops, op)
			}
			writes = append(writes, ops)
		}
		return writes
	}
	apply := func(s *Server, did string, ops []Op) {
		if _, err := s.repoman.applyWrites(t.Context(), mustRepoActor(t, s, did).Repo, ops, nil, nil); err != nil {
			t.Errorf("a write: %v", err)
		}
	}

	alone, together := start(), start()
	for step := range steps { // in turn
		for i, did := range alone.dids {
			apply(alone.s, did, history(i)[step])
		}
	}
	transactions := 0
	together.s.evtpersister.AfterPersist = func() { transactions++ }
	var sent []*firehose.Event
	broadcast := together.s.evtpersister.Broadcast
	together.s.evtpersister.Broadcast = func(e *firehose.Event) { sent = append(sent, e); broadcast(e) }
	var wg sync.WaitGroup
	for i, did := range together.dids {
		wg.Go(func() {
			for _, ops := range history(i) {
				apply(together.s, did, ops)
			}
		})
	}
	wg.Wait()
	if len(sent) <= transactions {
		t.Errorf("%d commits in %d transactions: none were stored together", len(sent), transactions)
	}
	t.Logf("%d commits in %d transactions", len(sent), transactions)

	// What is there of an account, without what depends on its DID, keys and the time.
	contents := func(on server, i int) (all []string) {
		did := on.dids[i]
		checkLinks(t, on.s, did)
		state := importState(t, on.s, did)
		head := state.Repo.Root
		for _, b := range state.Blocks {
			if !bytes.Equal(b.Cid, head) {
				all = append(all, fmt.Sprintf("block %x", b.Cid))
			}
		}
		for _, r := range state.Records {
			all = append(all, fmt.Sprintf("record %s/%s %s %x", r.Nsid, r.Rkey, r.Cid, r.Value))
		}
		var blobs []models.Blob
		if err := on.s.db.Client().Where("did = ?", did).Order("cid").Find(&blobs).Error; err != nil {
			t.Fatal(err)
		}
		for _, b := range blobs {
			all = append(all, fmt.Sprintf("blob %x with %d records", b.Cid, b.RefCount))
		}
		for path, c := range walkMstLeaves(t, on.s, did) {
			all = append(all, fmt.Sprintf("leaf %s %s", path, c))
		}
		slices.Sort(all)
		return all
	}
	for i := range accounts {
		if a, b := contents(alone, i), contents(together, i); !slices.Equal(a, b) {
			t.Errorf("account %d has one after the other\n%s\nand together\n%s", i, strings.Join(a, "\n"), strings.Join(b, "\n"))
		}
	}

	revs := map[string]string{}
	for i, e := range sent {
		c := e.RepoCommit
		if i > 0 && e.Sequence() != sent[i-1].Sequence()+1 {
			t.Errorf("event %d was sent after %d", e.Sequence(), sent[i-1].Sequence())
		}
		if before, ok := revs[c.Repo]; ok && c.Since.ValOr("") != before {
			t.Errorf("a commit of %s builds on %s and not on %s", c.Repo, c.Since.ValOr(""), before)
		}
		revs[c.Repo] = c.Rev
	}
	for _, did := range together.dids {
		if repo := getRepo(t, together.s, did); repo.Rev != revs[did] {
			t.Errorf("%s is at %s, and the last event at %s", did, repo.Rev, revs[did])
		}
	}
}

// Every second or fourth commit fails, some at once and some after all they write but
// their event. Nothing of theirs is left, in the database, in S3's queue or on the
// firehose, their numbers go to the next commits, and their accounts can go on writing.
func TestCommitGroupsWithEveryNthFailing(t *testing.T) {
	for _, nth := range []int{2, 4} {
		t.Run(fmt.Sprint(nth), func(t *testing.T) { testCommitGroupsWithEveryNthFailing(t, nth) })
	}
}

func testCommitGroupsWithEveryNthFailing(t *testing.T, nth int) {
	const accounts = 16
	noGroupTime(t)
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	s.repoman = NewRepoMan(s)
	var dids []string
	for i := range accounts {
		acct := s.createTestAccount(t, fmt.Sprintf("a%d.pds.test", i))
		s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
		uploadTestBlob(t, s, acct, "old blob")
		uploadTestBlob(t, s, acct, "new blob")
		dids = append(dids, acct.Did)
	}
	oldCID, old := blobRecord(t, "old blob")
	_, replacement := blobRecord(t, "new blob")
	_, missing := blobRecord(t, "not uploaded")
	op := func(typ OpType, key string, rec *MarshalableMap) Op {
		return Op{Type: typ, Collection: "app.bsky.feed.post", Rkey: &key, Record: rec}
	}
	for _, did := range dids {
		mustApply(t, s, did, op(OpTypeCreate, "one", &old))
	}
	// Half of them fail when their event is stored, and the others name no blob.
	bad := func(i int) bool { return i%nth == nth-1 }
	late := func(i int) bool { return bad(i) && i/nth%2 == 0 }
	var lates []string
	for i, did := range dids {
		if late(i) {
			lates = append(lates, "'"+did+"'")
		}
	}
	if err := s.db.Client().Exec("CREATE TRIGGER fail_event BEFORE INSERT ON event_records WHEN NEW.did IN (" + strings.Join(lates, ",") + ") BEGIN SELECT RAISE(ABORT, 'no event'); END").Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Client().Exec("UPDATE blobs SET storage = 's3'").Error; err != nil {
		t.Fatal(err)
	}
	deletedFromS3 := recordS3Deletes(t, s)

	p := s.evtpersister
	var sent []*firehose.Event
	broadcast, transactions := p.Broadcast, 0
	p.Broadcast = func(e *firehose.Event) { sent = append(sent, e); broadcast(e) }
	p.AfterPersist = func() { transactions++ }
	first := p.Seq + 1

	before := map[string]storedRepo{}
	for _, did := range dids {
		before[did] = importState(t, s, did)
	}
	tx, err := s.db.Client().Statement.ConnPool.(gorm.ConnPoolBeginner).BeginTx(t.Context(), nil) // so that they all wait
	if err != nil {
		t.Fatal(err)
	}
	errs := make([]error, accounts)
	var wg sync.WaitGroup
	for i, did := range dids {
		repo := mustRepoActor(t, s, did).Repo
		wg.Go(func() {
			next := &replacement
			if bad(i) && !late(i) {
				next = &missing
			}
			// The update leaves the old blob without a record, so it goes, from S3 too.
			_, _, errs[i] = s.repoman.applyWritesMode(t.Context(), repo, []Op{op(OpTypeUpdate, "one", next), op(OpTypeCreate, "two", rmPostRecord("x"))}, nil, nil, false)
		})
		for waiting := -1; waiting < i; time.Sleep(100 * time.Microsecond) { // in this order
			p.queue.mu.Lock()
			if waiting = len(p.queue.waiting) - 1; p.queue.led {
				waiting++
			}
			p.queue.mu.Unlock()
		}
	}
	if err := tx.(gorm.TxCommitter).Rollback(); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if transactions != accounts/nth { // each ends with one that fails
		t.Errorf("%d transactions", transactions)
	}

	var stored []*firehose.Event
	if err := p.Playback(t.Context(), first-1, func(e *firehose.Event) error { stored = append(stored, e); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(sent) != accounts-accounts/nth || len(stored) != len(sent) {
		t.Fatalf("sent %d events, and stored %d", len(sent), len(stored))
	}
	n := 0
	var gone []string // from S3
	for i, did := range dids {
		if !bad(i) {
			gone = append(gone, s3BlobKey(did, cidutil.KeyOf(oldCID)))
			if errs[i] != nil {
				t.Errorf("commit %d: %v", i, errs[i])
			}
			for name, e := range map[string]*firehose.Event{"sent": sent[n], "stored": stored[n]} {
				if repo := getRepo(t, s, did); e.Sequence() != first+int64(n) || e.RepoCommit.Repo != did || e.RepoCommit.Rev != repo.Rev || cid.MustParse(e.RepoCommit.Commit.Link).KeyString() != string(repo.Root) {
					t.Errorf("%s event %d is %d of %s at %s, want %d of %s at %s", name, n, e.Sequence(), e.RepoCommit.Repo, e.RepoCommit.Rev, first+int64(n), did, repo.Rev)
				}
			}
			n++
		} else if want := map[bool]string{true: "no event", false: "Could not find blob"}[late(i)]; errs[i] == nil || !strings.Contains(errs[i].Error(), want) {
			t.Errorf("commit %d: %v, want %q", i, errs[i], want)
		} else if !reflect.DeepEqual(before[did], importState(t, s, did)) {
			t.Errorf("commit %d left something", i)
		}
		checkLinks(t, s, did)
	}

	deletedFromS3(gone...)

	// The next commit of each builds on what is stored.
	if err := s.db.Client().Exec("DROP TRIGGER fail_event").Error; err != nil {
		t.Fatal(err)
	}
	for _, did := range dids {
		rev := getRepo(t, s, did).Rev
		mustApply(t, s, did, op(OpTypeUpdate, "one", rmPostRecord("next")))
		if c := sent[len(sent)-1].RepoCommit; c.Repo != did || c.Since.ValOr("") != rev {
			t.Errorf("the next commit of %s builds on %q, and it was at %q", c.Repo, c.Since.ValOr(""), rev)
		}
		checkLinks(t, s, did)
	}
}

// Requests for the same account never share a transaction: the next one looks at the
// repository when the one before is stored, or has failed. So of those that name the same
// commit or record as the current one, the first that doesn't fail is stored, and the
// others hear what is there now.
//
// The swap itself is checked before a commit is handed over, and doesn't run again with
// the group. So this is about the account's lock, which has to last until the commit's
// outcome is known, and about what each request hears if its group is stored again.
func TestSwapsInCommitGroups(t *testing.T) {
	const accounts, clients, rounds = 6, 5, 8
	noGroupTime(t)
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	s.repoman = NewRepoMan(s)
	commits, transactions := 0, 0
	broadcast := s.evtpersister.Broadcast
	s.evtpersister.Broadcast = func(e *firehose.Event) { commits++; broadcast(e) }
	var dids []string
	for i := range accounts {
		acct := s.createTestAccount(t, fmt.Sprintf("a%d.pds.test", i))
		s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
		mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("one"), Record: rmPostRecord("first")})
		dids = append(dids, acct.Did)
	}
	s.evtpersister.AfterPersist = func() { transactions++ }
	commits = 0
	_, missing := blobRecord(t, "not uploaded")

	current := func(did string) (root, record cbor.CID) {
		var rec models.Record
		if err := s.db.Client().Where("did = ? AND rkey = 'one'", did).First(&rec).Error; err != nil {
			t.Error(err)
		}
		root, err := cbor.ParseCIDBytes(getRepo(t, s, did).Root)
		if err != nil {
			t.Error(err)
		}
		if record, err = cbor.ParseCIDString(rec.Cid); err != nil {
			t.Error(err)
		}
		return root, record
	}
	queue := &s.evtpersister.queue
	for round := range rounds {
		// Those whose commits failed before would go alone.
		queue.mu.Lock()
		queue.alone = nil
		queue.mu.Unlock()
		tx, err := s.db.Client().Statement.ConnPool.(gorm.ConnPoolBeginner).BeginTx(t.Context(), nil) // so that they all wait
		if err != nil {
			t.Fatal(err)
		}
		byCommit := func(a int) bool { return (a+round)%2 == 0 }
		bad := func(a int) int { return (a + round) % clients } // names a blob that isn't there
		var roots, records [accounts]cbor.CID
		var errs [accounts][clients]error
		var wg sync.WaitGroup
		for a, did := range dids {
			roots[a], records[a] = current(did)
			repo := mustRepoActor(t, s, did).Repo
			for c := range clients {
				wg.Go(func() {
					op := Op{Type: OpTypeUpdate, Collection: "app.bsky.feed.post", Rkey: strPtr("one"), Record: rmPostRecord(fmt.Sprint(round, " by ", c))}
					if c == bad(a) {
						op.Record = &missing
					}
					var swap *repoSwap
					if byCommit(a) {
						swap = &repoSwap{key: cidutil.KeyOf(roots[a])}
					} else {
						op.SwapRecord = &repoSwap{key: cidutil.KeyOf(records[a])}
					}
					_, errs[a][c] = s.repoman.applyWrites(t.Context(), repo, []Op{op}, swap, nil)
				})
			}
		}
		for waiting := 0; waiting < accounts-1; time.Sleep(100 * time.Microsecond) { // one of each account, and one of them stores
			queue.mu.Lock()
			waiting = len(queue.waiting)
			queue.mu.Unlock()
		}
		if err := tx.(gorm.TxCommitter).Rollback(); err != nil {
			t.Fatal(err)
		}
		wg.Wait()
		for a, did := range dids {
			root, record := current(did)
			lost := "Commit was at " + root.String()
			if !byCommit(a) {
				lost = "Record was at " + record.String()
			}
			stored := 0
			for c, err := range errs[a] {
				switch {
				case err == nil && c != bad(a):
					stored++
				case err != nil && c == bad(a) && strings.Contains(err.Error(), "Could not find blob"):
				case err != nil && errors.Is(err, errInvalidSwap) && err.Error() == lost:
				default:
					t.Errorf("account %d, client %d: %v, want nil or %q", a, c, err, lost)
				}
			}
			if stored != 1 {
				t.Errorf("%d of the requests with the same swap were stored", stored)
			}
		}
	}
	if commits != accounts*rounds || transactions >= commits {
		t.Errorf("%d commits in %d transactions, want %d in fewer", commits, transactions, accounts*rounds)
	}
	for _, did := range dids {
		checkLinks(t, s, did)
	}
}

// At shutdown the requests that wait for each other are stored and answered.
func TestCommitGroupsAtShutdown(t *testing.T) {
	const clients = 24
	s := newServerFromArgsWithLogger(t, "test", logging.New(io.Discard, slog.LevelInfo))
	type client struct {
		did    string
		header string
	}
	var all []client
	for i := range clients {
		acct := s.createTestAccount(t, fmt.Sprintf("a%d.pds.test", i))
		s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
		all = append(all, client{acct.Did, sessionHeader(t, s, acct.Did)["Authorization"]})
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.listen = func(context.Context, string) (net.Listener, error) { return ln, nil }
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()

	answered := make([][]string, clients)
	web := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: clients}}
	defer web.CloseIdleConnections()
	var wg sync.WaitGroup
	var posts atomic.Int64
	for i, c := range all {
		wg.Go(func() {
			for n := 0; ; n++ {
				body := fmt.Sprintf(`{"repo":%q,"collection":"app.bsky.feed.post","record":{"$type":"app.bsky.feed.post","text":"%d","createdAt":"2026-01-01T00:00:00Z"}}`, c.did, n)
				r, err := http.NewRequest("POST", "http://"+ln.Addr().String()+"/xrpc/com.atproto.repo.createRecord", strings.NewReader(body))
				if err != nil {
					t.Error(err)
					return
				}
				r.Header.Set("Authorization", c.header)
				r.Header.Set("Content-Type", "application/json")
				resp, err := web.Do(r)
				if err != nil {
					if ctx.Err() == nil {
						t.Error(err)
					}
					return
				}
				var out struct{ URI string }
				err = json.NewDecoder(resp.Body).Decode(&out)
				resp.Body.Close()
				if resp.StatusCode != 200 || err != nil {
					t.Errorf("a post got %d, %v", resp.StatusCode, err)
					return
				}
				answered[i] = append(answered[i], out.URI)
				posts.Add(1)
			}
		})
	}
	for start := time.Now(); posts.Load() < 300 && time.Since(start) < 30*time.Second; {
		time.Sleep(time.Millisecond)
	}
	stop()
	wg.Wait()
	if err := <-done; err != nil {
		t.Error(err)
	}
	for i, c := range all {
		var stored []string
		if err := s.db.Client().Raw("SELECT 'at://' || did || '/' || nsid || '/' || rkey FROM records WHERE did = ?", c.did).Scan(&stored).Error; err != nil {
			t.Fatal(err)
		}
		slices.Sort(stored)
		slices.Sort(answered[i])
		if !slices.Equal(stored, answered[i]) {
			t.Errorf("%s has %d records, and was told of %d", c.did, len(stored), len(answered[i]))
		}
	}
	q := &s.evtpersister.queue
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.led || len(q.waiting) > 0 {
		t.Errorf("%d commits still wait", len(q.waiting))
	}
	t.Logf("%d posts", posts.Load())
}
