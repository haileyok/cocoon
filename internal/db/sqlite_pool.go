package db

import (
	"context"
	"database/sql"
	"errors"
	"strings"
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
	turn turn
}

// NewSQLitePool returns a pool of db's connections.
func NewSQLitePool(db *sql.DB) *SQLitePool {
	return &SQLitePool{DB: db, turn: turn{wake: make(chan struct{}, 1), ended: make(chan struct{}, 1), maxWait: maxWriteWait}}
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
	defer p.turn.end()
	return p.DB.ExecContext(ctx, query, args...)
}

func (p *SQLitePool) BeginTx(ctx context.Context, opts *sql.TxOptions) (gorm.ConnPool, error) {
	if err := p.turn.take(ctx); err != nil {
		return nil, err
	}
	tx, err := p.DB.BeginTx(ctx, opts)
	if err != nil {
		p.turn.end()
		return nil, err
	}
	return &sqliteTx{Tx: tx, turn: &p.turn}, nil
}

// sqliteTx gives the turn back at its end. If its context ends, database/sql
// rolls it back at once, but the turn lasts until Commit or Rollback is called.
type sqliteTx struct {
	*sql.Tx
	turn  *turn
	ended atomic.Bool
}

func (t *sqliteTx) end() {
	if t.ended.CompareAndSwap(false, true) {
		t.turn.end()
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

// turn is a lock that a waiter can stop waiting for. Like sync.Mutex it lets a
// running goroutine go before one that has to be woken first: handing it over
// in order would leave the database idle for that long at every turn.
type turn struct {
	taken   atomic.Bool
	waiting atomic.Int32
	maxWait time.Duration
	wake    chan struct{} // holds one: it has ended, try again
	ended   chan struct{} // holds one: there was a turn since this was last received
}

func (t *turn) take(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if t.taken.CompareAndSwap(false, true) {
		return nil
	}
	// Registered before the next try: an end() that this try comes too early
	// for sees that someone is waiting.
	t.waiting.Add(1)
	defer t.waiting.Add(-1)
	timeout := time.NewTimer(t.maxWait)
	defer timeout.Stop()
	for !t.taken.CompareAndSwap(false, true) {
		select {
		case <-t.wake:
		case <-ctx.Done():
			return ctx.Err()
		case <-timeout.C:
			return ErrWriteWait
		}
	}
	return nil
}

func (t *turn) end() {
	t.taken.Store(false)
	select {
	case t.ended <- struct{}{}:
	default:
	}
	if t.waiting.Load() > 0 {
		select {
		case t.wake <- struct{}{}:
		default: // not yet received, so someone will still try
		}
	}
}
