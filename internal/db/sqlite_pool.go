package db

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gorm.io/gorm"
)

// SQLitePool is a connection pool for a SQLite database whose writers take
// turns. SQLite has one write lock and no queue for it: whoever finds it taken
// sleeps, up to 100 ms at a time, and tries again, while others that happen to
// ask at the right moment go first. Here a writer is woken as soon as the one
// before it is done, and it takes a connection only then.
//
// Other processes don't know of the turns. Between them and this one SQLite's
// own lock decides, as before.
//
// Every transaction counts as a writer, since cocoon's begin with the write
// lock, and so does every Exec. A statement that writes and returns rows does
// not: run it in a transaction.
type SQLitePool struct {
	*sql.DB
	turn  turn
	wrote chan struct{} // holds one: a writer has ended since this was last received
}

// end gives the turn back and tells KeepCheckpointed.
func (p *SQLitePool) end() {
	p.turn.end()
	select {
	case p.wrote <- struct{}{}:
	default:
	}
}

// NewSQLitePool returns a pool of db's connections.
func NewSQLitePool(db *sql.DB) *SQLitePool {
	return &SQLitePool{DB: db, turn: turn{maxWait: maxWriteWait}, wrote: make(chan struct{}, 1)}
}

// GetDBConn is what gorm.DB.DB returns.
func (p *SQLitePool) GetDBConn() (*sql.DB, error) { return p.DB, nil }

func (p *SQLitePool) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if strings.HasPrefix(query, "VACUUM INTO") {
		// A backup. It only reads, for as long as it takes to copy the database.
		return p.DB.ExecContext(ctx, query, args...)
	}
	if err := p.turn.take(ctx); err != nil {
		return nil, err
	}
	defer p.end()
	return p.DB.ExecContext(ctx, query, args...)
}

func (p *SQLitePool) BeginTx(ctx context.Context, opts *sql.TxOptions) (gorm.ConnPool, error) {
	if err := p.turn.take(ctx); err != nil {
		return nil, err
	}
	tx, err := p.DB.BeginTx(ctx, opts)
	if err != nil {
		p.end()
		return nil, err
	}
	return &sqliteTx{Tx: tx, pool: p}, nil
}

// sqliteTx gives the turn back at its end. If its context ends, database/sql
// rolls it back at once, but the turn lasts until Commit or Rollback is called.
type sqliteTx struct {
	*sql.Tx
	pool  *SQLitePool
	ended atomic.Bool
}

func (t *sqliteTx) end() {
	if t.ended.CompareAndSwap(false, true) {
		t.pool.end()
	}
}

func (t *sqliteTx) Commit() error {
	defer t.end()
	return t.Tx.Commit()
}

func (t *sqliteTx) Rollback() error {
	defer t.end()
	return t.Tx.Rollback()
}

// ErrWriteWait is the error for a writer whose turn did not come. One cause is
// a transaction that was opened inside another: it waits for itself.
var ErrWriteWait = errors.New("database is locked: waited too long for the write lock")

// maxWriteWait is how long a writer waits, the same as for SQLite's lock.
const maxWriteWait = 10 * time.Second

// turnPatience is how long a writer waits before the turn is handed to it.
const turnPatience = time.Millisecond

// turn is sync.Mutex with a way to stop waiting. Like that it lets a running
// goroutine go before one that has to be woken first, since the database would
// be idle for that long at every turn. And like that it hands the turn to whoever
// has waited for a while, or a writer that begins again at once would keep all
// others out.
type turn struct {
	maxWait time.Duration

	mu    sync.Mutex
	taken bool
	queue []*waiter // the longest wait first
}

type waiter struct {
	since  time.Time
	handed bool          // guarded by turn.mu: the turn is this waiter's
	wake   chan struct{} // holds one: look again
}

func (t *turn) take(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	t.mu.Lock()
	if !t.taken {
		t.taken = true
		t.mu.Unlock()
		return nil
	}
	w := &waiter{since: time.Now(), wake: make(chan struct{}, 1)}
	t.queue = append(t.queue, w)
	t.mu.Unlock()

	timeout := time.NewTimer(t.maxWait)
	defer timeout.Stop()
	for {
		var err error
		select {
		case <-w.wake:
		case <-ctx.Done():
			err = ctx.Err()
		case <-timeout.C:
			err = ErrWriteWait
		}
		if taken, waiting := t.look(w, err != nil); taken {
			// Even if err: this waiter may have been the one that was woken. A
			// caller whose context has ended gets no further than its turn.
			return nil
		} else if !waiting {
			return err
		}
	}
}

// look takes the turn for w if it can. If it can't and w gives up, w leaves.
func (t *turn) look(w *waiter, giveUp bool) (taken, waiting bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if w.handed {
		return true, false
	}
	if t.taken && !giveUp {
		return false, true
	}
	taken = !t.taken
	t.taken = true
	t.leave(w)
	return taken, false
}

func (t *turn) leave(w *waiter) {
	i := slices.Index(t.queue, w)
	t.queue = slices.Delete(t.queue, i, i+1)
}

func (t *turn) end() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.queue) == 0 {
		t.taken = false
		return
	}
	w := t.queue[0]
	if time.Since(w.since) < turnPatience {
		t.taken = false
	} else {
		w.handed = true
		t.leave(w)
	}
	select {
	case w.wake <- struct{}{}:
	default: // it is about to look anyway
	}
}
