package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"gorm.io/gorm"
)

// openPool opens a database as the server does. Pools of one file are to each
// other what processes are: neither knows of the other's turns.
func openPool(t *testing.T, file string) *SQLitePool {
	t.Helper()
	conn, err := sql.Open("sqlite3", file+"?_busy_timeout=10000&_txlock=immediate&_synchronous=NORMAL&_journal_mode=WAL")
	if err != nil {
		t.Fatal(err)
	}
	conn.SetMaxIdleConns(64)
	t.Cleanup(func() { conn.Close() })
	if _, err := conn.Exec("CREATE TABLE IF NOT EXISTS n (id INTEGER PRIMARY KEY, v INTEGER)"); err != nil {
		t.Fatal(err)
	}
	return NewSQLitePool(conn)
}

func begin(t *testing.T, p *SQLitePool) *sqliteTx {
	t.Helper()
	tx, err := p.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return tx.(*sqliteTx)
}

// state returns whether someone has the turn, and how many wait for it.
func (t *turn) state() (taken bool, waiting int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.taken, len(t.queue)
}

// waitForWaiters waits until n writers wait for their turn.
func waitForWaiters(t *testing.T, p *SQLitePool, n int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		if _, waiting := p.turn.state(); waiting == n {
			return
		} else if time.Now().After(deadline) {
			t.Fatalf("%d writers wait, want %d", waiting, n)
		}
	}
}

// Writers that give up at random moments never take a turn with them, and the
// rest all get theirs.
func TestWritersTakeTurns(t *testing.T) {
	p := openPool(t, filepath.Join(t.TempDir(), "a.db"))
	p.turn.maxWait = time.Minute
	var inside, most, done, gaveUp atomic.Int64
	var wg sync.WaitGroup
	for w := range 32 {
		wg.Go(func() {
			r := rand.New(rand.NewPCG(1, uint64(w)))
			for i := range 100 {
				ctx, cancel := context.WithCancel(t.Context())
				if r.IntN(3) == 0 {
					time.AfterFunc(time.Duration(r.IntN(3000))*time.Microsecond, cancel)
				}
				err := func() error {
					if i%4 == 0 {
						_, err := p.ExecContext(ctx, "INSERT INTO n (v) VALUES (1)")
						return err
					}
					tx, err := p.BeginTx(ctx, nil)
					if err != nil {
						return err
					}
					most.Store(max(most.Load(), inside.Add(1)))
					_, err = tx.ExecContext(ctx, "INSERT INTO n (v) VALUES (1)")
					inside.Add(-1) // before the end, which lets the next one in
					if end := tx.(gorm.TxCommitter); err != nil {
						_ = end.Rollback()
						return err
					} else {
						return end.Commit()
					}
				}()
				switch {
				case err == nil:
					done.Add(1)
				case ctx.Err() != nil:
					gaveUp.Add(1)
				default:
					t.Errorf("writer %d: %v", w, err)
				}
				cancel()
			}
		})
	}
	wg.Wait()
	if most.Load() != 1 {
		t.Errorf("%d transactions at once", most.Load())
	}
	if taken, waiting := p.turn.state(); taken || waiting != 0 {
		t.Errorf("at the end the turn is taken (%t) or waited for (%d)", taken, waiting)
	}
	if done.Load() == 0 || gaveUp.Load() == 0 {
		t.Errorf("%d done, %d gave up: the test shows nothing", done.Load(), gaveUp.Load())
	}
	// Reading this takes no turn. A COMMIT cut off by its context may have
	// taken effect, so the count is a lower bound.
	var n int64
	if err := p.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM n").Scan(&n); err != nil || n < done.Load() {
		t.Errorf("%d rows for %d writes: %v", n, done.Load(), err)
	}
}

// A writer whose request has ended stops waiting. Until its turn comes it holds
// no connection, and nobody who reads waits for it.
func TestWaitingWriter(t *testing.T) {
	p := openPool(t, filepath.Join(t.TempDir(), "a.db"))
	p.DB.SetMaxOpenConns(2)
	holder := begin(t, p)
	ctx, cancel := context.WithCancel(t.Context())
	errs := make(chan error)
	for i := range 10 {
		go func() {
			if i%2 == 0 {
				_, err := p.ExecContext(ctx, "INSERT INTO n (v) VALUES (1)")
				errs <- err
				return
			}
			_, err := p.BeginTx(ctx, nil)
			errs <- err
		}()
	}
	waitForWaiters(t, p, 10)
	if n := p.DB.Stats().InUse; n != 1 {
		t.Errorf("%d connections in use, want the holder's only", n)
	}
	var n int
	if err := p.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM n").Scan(&n); err != nil {
		t.Error(err)
	}
	cancel()
	for range 10 {
		if err := <-errs; !errors.Is(err, context.Canceled) {
			t.Errorf("a writer whose request ended got %v", err)
		}
	}
	if err := holder.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := begin(t, p).Rollback(); err != nil {
		t.Error(err)
	}
}

// A writer that begins again as soon as it has ended doesn't keep another out.
func TestWriterThatNeverPauses(t *testing.T) {
	p := openPool(t, filepath.Join(t.TempDir(), "a.db"))
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if p.turn.take(context.Background()) != nil {
				continue
			}
			time.Sleep(300 * time.Microsecond)
			p.turn.end()
		}
	})
	var longest time.Duration
	for range 200 {
		start := time.Now()
		tx := begin(t, p)
		longest = max(longest, time.Since(start))
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
	// One turn of the other and a millisecond, with room for a busy machine.
	if longest > 500*time.Millisecond {
		t.Errorf("a writer waited %v", longest)
	}
}

// A writer whose request ends just as its turn comes passes the turn on.
func TestGivingUpPassesTheTurnOn(t *testing.T) {
	woken := 0
	for range 500 {
		lock := turn{maxWait: 2 * time.Second}
		if err := lock.take(t.Context()); err != nil {
			t.Fatal(err)
		}
		queued := func(n int) {
			for waiting := -1; waiting != n; runtime.Gosched() {
				_, waiting = lock.state()
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		first, second := make(chan error, 1), make(chan error, 1)
		go func() { first <- lock.take(ctx) }()
		queued(1)
		go func() { second <- lock.take(t.Context()) }()
		queued(2)
		lock.end()
		cancel()
		if <-first == nil {
			woken++
			lock.end()
		}
		if err := <-second; err != nil {
			t.Fatalf("the writer behind it: %v", err)
		}
		lock.end()
	}
	if woken == 0 {
		t.Error("the first writer never got its turn: the test shows nothing")
	}
}

// A transaction inside another waits for itself. It fails in the end, as it
// does on SQLite's own lock, and everyone else goes on.
func TestNestedWriterFails(t *testing.T) {
	p := openPool(t, filepath.Join(t.TempDir(), "a.db"))
	p.turn.maxWait = 50 * time.Millisecond
	outer := begin(t, p)
	if _, err := p.BeginTx(t.Context(), nil); !errors.Is(err, ErrWriteWait) {
		t.Errorf("a nested transaction got %v", err)
	}
	if _, err := p.ExecContext(t.Context(), "INSERT INTO n (v) VALUES (1)"); !errors.Is(err, ErrWriteWait) {
		t.Errorf("a nested write got %v", err)
	}
	if err := outer.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := begin(t, p).Commit(); err != nil {
		t.Error(err)
	}
}

// The turn is given back once, however often a transaction is ended.
func TestTransactionEndsOnce(t *testing.T) {
	p := openPool(t, filepath.Join(t.TempDir(), "a.db"))
	first := begin(t, p)
	if err := first.Commit(); err != nil {
		t.Fatal(err)
	}
	second := begin(t, p)
	if err := first.Rollback(); !errors.Is(err, sql.ErrTxDone) {
		t.Errorf("ending a transaction twice: %v", err)
	}
	if taken, _ := p.turn.state(); !taken {
		t.Error("the first transaction gave back the turn of the second")
	}
	if err := second.Rollback(); err != nil {
		t.Fatal(err)
	}
	// BEGIN fails.
	ctx, cancel := context.WithCancel(t.Context())
	p.DB.SetMaxOpenConns(1)
	conn, err := p.DB.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(20*time.Millisecond, cancel)
	if _, err := p.BeginTx(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("a transaction without a connection: %v", err)
	}
	conn.Close()
	if taken, _ := p.turn.state(); taken {
		t.Error("a transaction that did not begin kept the turn")
	}
}

// A backup takes no turn and waits for none.
func TestVacuumIntoTakesNoTurn(t *testing.T) {
	dir := t.TempDir()
	p := openPool(t, filepath.Join(dir, "a.db"))
	p.turn.maxWait = 50 * time.Millisecond
	holder := begin(t, p)
	if _, err := p.ExecContext(t.Context(), "VACUUM INTO ?", filepath.Join(dir, "copy.db")); err != nil {
		t.Error(err)
	}
	if err := holder.Rollback(); err != nil {
		t.Fatal(err)
	}
}

// Another process writes to the same database. SQLite's lock decides between
// the two, and nobody's write fails.
func TestWritersOfTwoProcesses(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a.db")
	server, tool := openPool(t, file), openPool(t, file)
	var wg sync.WaitGroup
	write := func(p *SQLitePool, n int) {
		for range n {
			tx, err := p.BeginTx(t.Context(), nil)
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := tx.ExecContext(t.Context(), "INSERT INTO n (v) VALUES (1)"); err != nil {
				t.Error(err)
			}
			if err := tx.(gorm.TxCommitter).Commit(); err != nil {
				t.Error(err)
			}
		}
	}
	for range 8 {
		wg.Go(func() { write(server, 200) })
	}
	wg.Go(func() { write(tool, 50) })
	wg.Wait()
	var n int
	if err := server.QueryRowContext(t.Context(), "SELECT COUNT(*) FROM n").Scan(&n); err != nil || n != 8*200+50 {
		t.Error(fmt.Errorf("%d rows: %w", n, err))
	}
}
