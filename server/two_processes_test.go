package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
	"gorm.io/gorm"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/models"
)

// `cocoon create-agent` and a running server store events in one database, each
// with a DbPersister of its own. The server's consumers have to get the events
// of both, each once and in order.

// twoProcesses is a database and the server that uses it.
type twoProcesses struct {
	t      *testing.T
	mdb    *modelDB
	server *DbPersister
	events *firehose.EventManager
	n      int
}

func newTwoProcesses(t *testing.T, mdb *modelDB) *twoProcesses {
	w := &twoProcesses{t: t, mdb: mdb}
	w.server = w.process()
	w.events = firehose.NewEventManager(w.server)
	return w
}

// process starts a process that stores events. It opens the database itself:
// within one process SQLite's writers take turns, and between two they don't.
func (w *twoProcesses) process() *DbPersister {
	w.t.Helper()
	var gdb *gorm.DB
	if w.mdb.backend == "postgres" {
		mdb, err := openModelPostgres(w.mdb.path)
		if err != nil {
			w.t.Fatal(err)
		}
		gdb = mdb.gdb
	} else {
		var err error
		if gdb, err = gorm.Open(SQLiteDialector(w.mdb.path, false), modelGormConfig()); err != nil {
			w.t.Fatal(err)
		}
	}
	pool, err := gdb.DB()
	if err != nil {
		w.t.Fatal(err)
	}
	if w.mdb.backend == "sqlite" {
		configureSQLitePool(pool)
	}
	w.t.Cleanup(func() { _ = pool.Close() })
	p, err := NewDbPersister(gdb, time.Hour)
	if err != nil {
		w.t.Fatal(err)
	}
	return p
}

func noWrite(*db.DB) error { return nil }

// batch makes n events that can be told from all others.
func (w *twoProcesses) batch(who string, n int) []*firehose.Event {
	events := make([]*firehose.Event, n)
	for i := range events {
		w.n++
		events[i] = identityEvent("did:plc:"+who, fmt.Sprintf("%s-%d.test", who, w.n))
	}
	return events
}

// store stores n events in one transaction.
func (w *twoProcesses) store(p *DbPersister, n int) {
	w.t.Helper()
	who := "command"
	if p == w.server {
		who = "server"
	}
	if err := p.persistWith(context.Background(), noWrite, w.batch(who, n)...); err != nil {
		w.t.Errorf("the %s can't store %d events: %v", who, n, err)
	}
}

func describeEvent(e *firehose.Event) string {
	return fmt.Sprint(e.Sequence(), " ", e.RepoIdentity.Handle.Val())
}

// stored lists the events after since as a consumer that replays gets them.
func (w *twoProcesses) stored(since int64) []string {
	w.t.Helper()
	var got []string
	if err := w.server.Playback(context.Background(), since, func(e *firehose.Event) error {
		got = append(got, describeEvent(e))
		return nil
	}); err != nil {
		w.t.Fatal(err)
	}
	return got
}

// subscribe connects a consumer. The function it returns requires that it got
// exactly the events stored after since, in order.
func (w *twoProcesses) subscribe(name string, since int64, cursor bool) (check func()) {
	w.t.Helper()
	var from *int64
	if cursor {
		from = &since
	}
	ctx, cancel := context.WithCancel(context.Background())
	events, done, err := w.events.Subscribe(ctx, name, nil, from)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { done(); cancel() })
	return func() {
		w.t.Helper()
		want := w.stored(since)
		var got []string
		quiet := 2 * time.Second
		for {
			select {
			case e := <-events:
				got = append(got, describeEvent(e))
				if len(got) == len(want) {
					quiet = 20 * time.Millisecond // for what is sent twice
				}
				continue
			case <-time.After(quiet):
			}
			break
		}
		if !slices.Equal(got, want) {
			w.t.Errorf("%s got\n  %s\nwant\n  %s", name, strings.Join(got, "\n  "), strings.Join(want, "\n  "))
		}
	}
}

// contiguous requires the stored events to have the numbers after since,
// without a gap: a process finds another's events by their numbers.
func (w *twoProcesses) contiguous(since int64) {
	w.t.Helper()
	for _, e := range w.stored(since) {
		var seq int64
		var handle string
		if _, err := fmt.Sscan(e, &seq, &handle); err != nil {
			w.t.Fatal(err)
		}
		if since++; seq != since {
			w.t.Fatalf("event %s has not the number %d", e, since)
		}
	}
}

func TestTwoProcessesStoreEvents(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		next := signupDBs(t, backend)
		for name, run := range map[string]func(w *twoProcesses){
			"the command stores an account": func(w *twoProcesses) {
				w.store(w.process(), 4)
			},
			"twelve commands": func(w *twoProcesses) {
				for range 12 {
					w.store(w.process(), 4)
				}
			},
			"the server stores more while the command runs": func(w *twoProcesses) {
				command := w.process()
				w.store(w.server, 3)
				w.store(command, 4)
			},
			"each stores several at once": func(w *twoProcesses) {
				command := w.process()
				for range 5 {
					w.store(w.server, 3)
					w.store(command, 4)
					w.store(command, 1)
				}
			},
			"in any order": func(w *twoProcesses) {
				seed := rand.Uint64()
				rnd := rand.New(rand.NewPCG(seed, 0))
				w.t.Logf("seed %d", seed)
				commands := []*DbPersister{w.process(), w.process()}
				for range 60 {
					switch i := rnd.IntN(6); i {
					case 0, 1:
						w.store(commands[i], 1+rnd.IntN(4))
					case 2:
						commands[rnd.IntN(2)] = w.process()
					default:
						w.store(w.server, 1+rnd.IntN(3))
					}
				}
			},
		} {
			t.Run(name, func(t *testing.T) {
				w := newTwoProcesses(t, next())
				w.store(w.server, 1)
				start := w.server.Seq
				live := w.subscribe("a live consumer", start, false)
				behind := w.subscribe("a consumer with a cursor", start-1, true)
				run(w)
				// It connects while the server has events that it hasn't sent.
				late := w.subscribe("a consumer that connects later", start, true)
				w.store(w.server, 2)
				live()
				behind()
				late()
				w.contiguous(start - 1)
			})
		}
	})
}

// TestTwoProcessesStartOnAnEmptyDatabase: each makes up the first number from
// the time it started.
func TestTwoProcessesStartOnAnEmptyDatabase(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		next := signupDBs(t, backend)
		for _, commandFirst := range []bool{true, false} {
			t.Run(fmt.Sprintf("command stores first %t", commandFirst), func(t *testing.T) {
				w := newTwoProcesses(t, next())
				live := w.subscribe("a live consumer", 0, false)
				all := w.subscribe("a consumer of everything", 0, true)
				command := w.process()
				command.Seq = w.server.Seq + 5 // it started five seconds later
				if !commandFirst {
					w.store(w.server, 2)
				}
				w.store(command, 4)
				w.store(w.server, 2)
				w.store(command, 1)
				w.store(w.server, 2)
				live()
				all()
			})
		}
	})
}

// TestTwoProcessesStoreEventsAtOnce has both write as fast as they can.
func TestTwoProcessesStoreEventsAtOnce(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		w := newTwoProcesses(t, signupDBs(t, backend)())
		w.store(w.server, 1)
		start := w.server.Seq
		live := w.subscribe("a live consumer", start, false)
		const n = 100
		processes := []*DbPersister{w.server, w.process(), w.process()}
		batches := make([][][]*firehose.Event, len(processes))
		for i, who := range []string{"server", "one", "two"} {
			for range n {
				batches[i] = append(batches[i], w.batch(who, 1+w.n%4))
			}
		}
		var wg sync.WaitGroup
		for i, p := range processes {
			wg.Go(func() {
				for _, b := range batches[i] {
					if err := p.persistWith(context.Background(), noWrite, b...); err != nil {
						t.Error(err)
					}
				}
			})
		}
		wg.Wait()
		w.store(w.server, 1)
		live()
		w.contiguous(start)
		if got := len(w.stored(start)); got != w.n-1 {
			t.Errorf("%d events are stored, want %d", got, w.n-1)
		}
	})
}

// TestReplayWhileAnotherProcessStores: consumers with cursors anywhere in many pages of
// events get exactly what the table has, while another process stores more and the replays
// let each other go on in the middle of a page.
func TestReplayWhileAnotherProcessStores(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		w := newTwoProcesses(t, signupDBs(t, backend)())
		for range 24 {
			w.store(w.server, 50+w.n%7) // more than two pages in all
		}
		if w.n < 2*playbackRows {
			t.Fatalf("%d events are too few", w.n)
		}
		other := w.process()
		more := make([][]*firehose.Event, 60)
		for i := range more {
			more[i] = w.batch("command", 1+i%20)
		}
		defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2)) // so that replays let others go on

		stop := make(chan struct{})
		var storing, replays sync.WaitGroup
		storing.Go(func() {
			defer close(stop)
			for _, b := range more {
				if err := other.persistWith(context.Background(), noWrite, b...); err != nil {
					t.Error(err)
				}
			}
		})
		cursors := []int64{0, 1, int64(playbackRows) - 1, int64(playbackRows), int64(playbackRows) + 1, 700, int64(w.n) - 700, 1200}
		got := make([][]*firehose.Event, len(cursors))
		for i, since := range cursors {
			replays.Go(func() {
				for last, ended := since, false; !ended; {
					select {
					case <-stop:
						ended = true // but read what was stored last
					default:
					}
					if err := w.server.Playback(context.Background(), last, func(e *firehose.Event) error {
						got[i], last = append(got[i], e), e.Sequence()
						return nil
					}); err != nil {
						t.Error(err)
						return
					}
				}
			})
		}
		storing.Wait()
		replays.Wait()

		// As the replay read them before it had a loop of its own.
		var records []models.EventRecord
		if err := w.server.Db.Order("seq asc").Find(&records).Error; err != nil {
			t.Fatal(err)
		}
		if len(records) != w.n {
			t.Fatalf("%d events are stored, want %d", len(records), w.n)
		}
		for i, since := range cursors {
			var want []*firehose.Event
			for _, rec := range records {
				if rec.Seq > since {
					e, err := firehose.UnmarshalStored(rec.Type, rec.Data)
					if err != nil {
						t.Fatal(err)
					}
					want = append(want, e)
				}
			}
			if !reflect.DeepEqual(got[i], want) {
				t.Errorf("after %d: got %d events, and not the %d stored ones in order", since, len(got[i]), len(want))
			}
		}
	})
}

// TestEventNumbersDontGoBack: the events another process stored can be gone
// again, except the newest. Their numbers look free then, but an event with one
// of them would be behind the cursor of everyone who has the newest.
func TestEventNumbersDontGoBack(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		w := newTwoProcesses(t, signupDBs(t, backend)())
		w.store(w.server, 1)
		start := w.server.Seq
		live := w.subscribe("a live consumer", start, false)
		command := w.process()
		w.store(command, 4)
		if err := command.pruneExpired(context.Background(), time.Now().Add(2*time.Hour)); err != nil {
			t.Fatal(err)
		}
		w.store(w.server, 2)
		live()
		if want := start + 4; len(w.stored(want)) != 2 {
			t.Errorf("after event %d: %v, want 2 events", want, w.stored(want))
		}
	})
}

// TestEventNumberTakenByAnOpenTransaction: the other process has stored its
// events and not committed them yet. Nobody can see them, or know whether they
// will stay.
func TestEventNumberTakenByAnOpenTransaction(t *testing.T) {
	ctx := context.Background()
	eachBackend(t, func(t *testing.T, backend string) {
		next := signupDBs(t, backend)
		for _, commits := range []bool{true, false} {
			t.Run(fmt.Sprintf("commits %t", commits), func(t *testing.T) {
				w := newTwoProcesses(t, next())
				w.store(w.server, 1)
				start := w.server.Seq
				live := w.subscribe("a live consumer", start, false)

				command := w.process()
				pool := withCommitPool(t, command)
				inserted, goOn := make(chan struct{}), make(chan struct{})
				pool.commit = func(tx *sql.Tx) error {
					close(inserted)
					<-goOn
					if commits {
						return tx.Commit()
					}
					return errors.Join(errors.New("the database shuts down"), tx.Rollback())
				}
				stored, mine := make(chan error, 1), make(chan error, 1)
				theirs, ours := w.batch("command", 4), w.batch("server", 3)
				go func() { stored <- command.persistWith(ctx, noWrite, theirs...) }()
				<-inserted
				go func() { mine <- w.server.persistWith(ctx, noWrite, ours...) }()
				select {
				case err := <-mine:
					t.Errorf("the server didn't wait for the other transaction (%v)", err)
					mine <- err
				case <-time.After(100 * time.Millisecond):
				}
				close(goOn)
				if err := <-stored; (err == nil) != commits {
					t.Fatalf("the command: %v", err)
				}
				if err := <-mine; err != nil {
					t.Fatalf("the server: %v", err)
				}
				live()
				w.contiguous(start)
				if want := map[bool]int{true: 7, false: 3}[commits]; len(w.stored(start)) != want {
					t.Errorf("stored %v, want %d events", w.stored(start), want)
				}
			})
		}
	})
}

// commitPool is a database whose COMMITs go through commit, if it is set.
type commitPool struct {
	*sql.DB
	commit func(*sql.Tx) error
}

type commitPoolTx struct {
	*sql.Tx
	pool *commitPool
}

func withCommitPool(t *testing.T, p *DbPersister) *commitPool {
	conn, err := p.Db.DB()
	if err != nil {
		t.Fatal(err)
	}
	pool := &commitPool{DB: conn}
	p.Db = p.Db.Session(&gorm.Session{NewDB: true})
	p.Db.Statement.ConnPool = pool
	return pool
}

func (p *commitPool) BeginTx(ctx context.Context, opts *sql.TxOptions) (gorm.ConnPool, error) {
	// A transaction that ends late must not be ended by its request.
	tx, err := p.DB.BeginTx(context.WithoutCancel(ctx), opts)
	return &commitPoolTx{tx, p}, err
}

func (t *commitPoolTx) Commit() error {
	if t.pool.commit == nil {
		return t.Tx.Commit()
	}
	return t.pool.commit(t.Tx)
}

// Rollback is also called after a COMMIT that failed, and then does nothing.
func (t *commitPoolTx) Rollback() error {
	if t.pool.commit == nil {
		return t.Tx.Rollback()
	}
	return sql.ErrTxDone
}

// TestEventsAfterAFailedCommit: a COMMIT that reports an error did nothing, or
// took effect, or still will. Another process's events are waiting to be sent
// too, or come right after it.
func TestEventsAfterAFailedCommit(t *testing.T) {
	ctx := context.Background()
	lost := errors.New("connection reset during COMMIT")
	eachBackend(t, func(t *testing.T, backend string) {
		next := signupDBs(t, backend)
		for outcome, stays := range map[string]bool{"nothing": false, "done": true, "later": true} {
			for _, command := range []string{"none", "before", "after", "before and after"} {
				t.Run(outcome+", command "+command, func(t *testing.T) {
					w := newTwoProcesses(t, next())
					w.store(w.server, 1)
					start := w.server.Seq
					live := w.subscribe("a live consumer", start, false)
					pool := withCommitPool(t, w.server)

					want := 2
					other := w.process()
					if strings.Contains(command, "before") {
						w.store(other, 4)
						want += 4
					}
					var late sync.WaitGroup
					defer late.Wait()
					pool.commit = func(tx *sql.Tx) error {
						switch outcome {
						case "nothing":
							_ = tx.Rollback()
						case "done":
							if err := tx.Commit(); err != nil {
								t.Error(err)
							}
						case "later":
							late.Go(func() {
								time.Sleep(50 * time.Millisecond)
								if err := tx.Commit(); err != nil {
									t.Error(err)
								}
							})
						}
						return lost
					}
					if err := w.server.persistWith(ctx, noWrite, w.batch("server", 3)...); !errors.Is(err, lost) {
						t.Fatalf("the COMMIT that fails: %v", err)
					}
					pool.commit = nil
					if stays {
						want += 3
					}
					if strings.Contains(command, "after") {
						w.store(other, 4)
						want += 4
					}
					w.store(w.server, 2)
					live()
					w.contiguous(start)
					if got := w.stored(start); len(got) != want {
						t.Errorf("stored %v, want %d events", got, want)
					}
				})
			}
		}
	})
}

// TestEventsAreSentAfterAFailedReading: the events are stored, but the server
// can't read them back to send them. They still come before later ones.
func TestEventsAreSentAfterAFailedReading(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		w := newTwoProcesses(t, signupDBs(t, backend)())
		w.store(w.server, 1)
		live := w.subscribe("a live consumer", w.server.Seq, false)
		failures, fail := 0, true
		if err := watched(w.server.Db).Callback().Row().Before("gorm:row").Register("test:fail", func(tx *gorm.DB) {
			if fail && strings.Contains(tx.Statement.SQL.String(), "type, data FROM event_records") {
				failures++
				_ = tx.AddError(errInjected)
			}
		}); err != nil {
			t.Fatal(err)
		}
		w.store(w.process(), 4)
		w.store(w.server, 2)
		if failures != 1 {
			t.Errorf("%d readings failed, want 1", failures)
		}
		fail = false
		w.store(w.server, 1)
		live()
	})
}

// TestCatchUp: a server that stores nothing itself looks for the events of
// others. It asks the relays to crawl it once for what it finds.
func TestCatchUp(t *testing.T) {
	ctx := context.Background()
	eachBackend(t, func(t *testing.T, backend string) {
		w := newTwoProcesses(t, signupDBs(t, backend)())
		notified := 0
		w.server.AfterPersist = func() { notified++ }
		catchUp := func(want int) {
			t.Helper()
			if err := w.server.catchUp(ctx); err != nil {
				t.Error(err)
			}
			if notified != want {
				t.Errorf("notified %d times, want %d", notified, want)
			}
		}
		catchUp(0) // an empty database
		w.store(w.server, 1)
		start := w.server.Seq
		live := w.subscribe("a live consumer", start, false)
		catchUp(1)
		w.store(w.process(), 4)
		catchUp(2)
		live()
		catchUp(2)
		live = w.subscribe("a second live consumer", w.server.Seq, false)
		w.store(w.server, 2)
		catchUp(3)
		live()

		// Consumers of a restarted server have their cursors for the rest.
		w.server = w.process()
		w.events = firehose.NewEventManager(w.server)
		live = w.subscribe("a consumer of the restarted server", w.server.Seq, false)
		catchUp(3)
		w.store(w.server, 1)
		live()
		w.contiguous(start - 1)
	})
}

// joinPersister calls joining when the first replay for a consumer has ended,
// and the consumer is not on the live stream yet.
type joinPersister struct {
	*DbPersister
	joining func()
}

func (p *joinPersister) Playback(ctx context.Context, since int64, cb func(*firehose.Event) error) error {
	err := p.DbPersister.Playback(ctx, since, cb)
	if joining := p.joining; joining != nil {
		p.joining = nil
		joining()
	}
	return err
}

// TestEventsStoredWhileAConsumerJoins must not wait for the next event.
func TestEventsStoredWhileAConsumerJoins(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		next := signupDBs(t, backend)
		for name, store := range map[string]func(w *twoProcesses){
			"one":                      func(w *twoProcesses) { w.store(w.server, 1) },
			"more than a replay reads": func(w *twoProcesses) { w.store(w.server, 600) },
			"another process's": func(w *twoProcesses) {
				w.store(w.process(), 4)
				if err := w.server.catchUp(context.Background()); err != nil {
					w.t.Error(err)
				}
			},
			"another process's, not sent yet": func(w *twoProcesses) {
				w.store(w.process(), 4)
				time.AfterFunc(20*time.Millisecond, func() {
					if err := w.server.catchUp(context.Background()); err != nil {
						w.t.Error(err)
					}
				})
			},
		} {
			t.Run(name, func(t *testing.T) {
				w := newTwoProcesses(t, next())
				w.store(w.server, 3)
				joined := make(chan struct{})
				w.events = firehose.NewEventManager(&joinPersister{w.server, func() { store(w); close(joined) }})
				check := w.subscribe("a consumer with a cursor", w.server.Seq-2, true)
				<-joined
				check()
			})
		}
	})
}

// TestServeSendsEventsOfOtherProcesses without an event of its own.
func TestServeSendsEventsOfOtherProcesses(t *testing.T) {
	s := newSubscribeTestServer(t)
	s.echo = echo.New()
	s.httpd = &http.Server{Addr: reserveTCPAddr(t), Handler: s.echo}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
		s.stopSpaceWorkers()
	}()
	events, stop, err := s.evtman.Subscribe(ctx, "a live consumer", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	command, err := NewDbPersister(s.db.Client(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Persist(ctx, identityEvent("did:plc:other", "other.test")); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-events:
		if e.Sequence() != command.Seq {
			t.Errorf("got event %d, want %d", e.Sequence(), command.Seq)
		}
	case <-time.After(10 * otherEventsInterval):
		t.Error("the event was not sent")
	}
}
