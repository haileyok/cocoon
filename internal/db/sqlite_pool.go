package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/haileyok/cocoon/internal/sqliteread"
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
	turn    chan struct{} // holds one while someone has the turn
	maxWait time.Duration
	wrote   chan struct{} // holds one: there may be something for KeepCheckpointed to do
	kept    atomic.Bool   // KeepCheckpointed was called

	readerMu     sync.RWMutex
	readers      *sqliteread.Pool // for DB.ReadAll; nil unless the database is a file
	readersKnown bool             // readers is what it will be
}

// NewSQLitePool returns a pool of db's connections.
func NewSQLitePool(db *sql.DB) *SQLitePool {
	return &SQLitePool{DB: db, turn: make(chan struct{}, 1), maxWait: maxWriteWait, wrote: make(chan struct{}, 1)}
}

// OpenSQLitePool returns a pool for the database dsn of the named driver. When
// its sql.DB is closed, the connections for DB.ReadAll are too.
func OpenSQLitePool(driverName, dsn string) (*SQLitePool, error) {
	named, err := sql.Open(driverName, dsn)
	if err != nil {
		return nil, err
	}
	c := &sqliteConnector{driver: named.Driver(), dsn: dsn}
	if err := named.Close(); err != nil { // it has opened nothing yet
		return nil, err
	}
	c.pool = NewSQLitePool(sql.OpenDB(c))
	return c.pool, nil
}

type sqliteConnector struct {
	driver driver.Driver
	dsn    string
	pool   *SQLitePool
}

func (c *sqliteConnector) Connect(context.Context) (driver.Conn, error) { return c.driver.Open(c.dsn) }
func (c *sqliteConnector) Driver() driver.Driver                        { return c.driver }

// Close is called by sql.DB.Close.
func (c *sqliteConnector) Close() error {
	c.pool.closeReaders()
	return nil
}

// take waits for the turn. Whoever asks first gets it first.
func (p *SQLitePool) take(ctx context.Context) error {
	timeout := time.NewTimer(p.maxWait)
	defer timeout.Stop()
	select {
	case p.turn <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timeout.C:
		return ErrWriteWait
	}
}

// end gives the turn back.
func (p *SQLitePool) end() {
	<-p.turn
	p.wake()
}

// wake makes KeepCheckpointed look at the WAL.
func (p *SQLitePool) wake() {
	select {
	case p.wrote <- struct{}{}:
	default:
	}
}

// withoutTurn matches what takes long and doesn't need SQLite's write lock: a
// backup only reads, and a PASSIVE checkpoint lets writers go on. The modes of
// a checkpoint that do need the lock wait for it as another process would.
var withoutTurn = regexp.MustCompile(`(?i)^\s*(VACUUM\s+INTO|PRAGMA\s+(\w+\.)?wal_checkpoint)\b`)

// GetDBConn is what gorm.DB.DB returns.
func (p *SQLitePool) GetDBConn() (*sql.DB, error) { return p.DB, nil }

func (p *SQLitePool) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	if withoutTurn.MatchString(query) {
		return p.DB.ExecContext(ctx, query, args...)
	}
	if err := p.take(ctx); err != nil {
		return nil, err
	}
	defer p.end()
	return p.DB.ExecContext(ctx, query, args...)
}

func (p *SQLitePool) BeginTx(ctx context.Context, opts *sql.TxOptions) (gorm.ConnPool, error) {
	if err := p.take(ctx); err != nil {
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
