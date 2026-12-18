package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"regexp"
	"strconv"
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
	fresh   chan struct{} // and for KeepSynced
	kept    atomic.Bool   // KeepCheckpointed runs
	least   atomic.Int64  // and leaves a WAL with fewer pages alone
	full    atomic.Bool   // with synchronous=FULL
	commits commitTimes   // of transactions

	commitPages atomic.Int64 // from which length of the WAL on commits copy it without KeepCheckpointed; 0 if they never do, or it never ran

	// The connection for writers, used by whoever has the turn; nil unless the
	// database is a file. See writeDB.
	writes      *sql.DB
	writesKnown bool         // writes is what it will be
	writeLimit  atomic.Int64 // the connection's wal_autocheckpoint, if it isn't what it was opened with: then ownLimit
	rest        *time.Timer  // closes it

	readerMu     sync.RWMutex
	readers      *sqliteread.Pool    // for DB.ReadAll; nil unless the database is a file
	ahead        *sqliteread.Pool    // for DB.ReadAhead; nil if readers is
	streams      *sqliteread.Pool    // for DB.ReadStream; nil if readers is
	mapping      *sqliteread.Mapping // which they read from; nil without MapReads
	readersKnown bool                // readers is what it will be
	watched      atomic.Bool         // everything goes through gorm: see ReadThroughDriver

	brake walBrake

	synced int            // pages of the WAL that the disk has in the database file, as far as KeepCheckpointed knows
	beside *besideCommits // how it copies

	// HeldUp is called, at most once a minute, when writers had to wait for the
	// disk to copy the WAL: for how long together since the last call, and how many
	// pages are in the WAL and how many of them are copied. Set it before
	// KeepCheckpointed.
	HeldUp func(held time.Duration, total, copied int)

	// Variables, so that tests can pretend to have little room and a slow disk.
	copyWAL     func(ctx context.Context, conn rowQuerier, mode string) (total, copied int, err error)
	longWAL     int
	besideUntil time.Duration
	longestStop time.Duration
	syncFile    func() error
	syncWAL     func(name string) error
}

// NewSQLitePool returns a pool of db's connections.
func NewSQLitePool(db *sql.DB) *SQLitePool {
	return &SQLitePool{
		DB: db, turn: make(chan struct{}, 1), maxWait: maxWriteWait, wrote: make(chan struct{}, 1), fresh: make(chan struct{}, 1),
		brake: walBrake{gate: make(chan struct{}, 1)}, longWAL: LongWALPages, copyWAL: checkpoint, besideUntil: besideUntil, longestStop: longestStop, syncWAL: syncWAL,
	}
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
	c.writes = sql.OpenDB(writeConnector{c})
	c.writes.SetMaxOpenConns(1)
	c.pool.writes = c.writes
	c.rest = time.AfterFunc(keepWriteConn, c.closeIdleWriter)
	c.pool.rest = c.rest
	return c.pool, nil
}

type sqliteConnector struct {
	driver driver.Driver
	dsn    string
	pool   *SQLitePool
	writes *sql.DB
	rest   *time.Timer
}

func (c *sqliteConnector) Connect(context.Context) (driver.Conn, error) { return c.driver.Open(c.dsn) }
func (c *sqliteConnector) Driver() driver.Driver                        { return c.driver }

// Close is called by sql.DB.Close.
func (c *sqliteConnector) Close() error {
	c.rest.Stop()
	c.pool.closeReaders()
	return c.writes.Close()
}

// closeIdleWriter closes the connection for writers, unless one is using it.
func (c *sqliteConnector) closeIdleWriter() {
	c.writes.SetMaxIdleConns(0)
	c.writes.SetMaxIdleConns(1)
	freeMemory()
}

// SQLite keeps the pages that a connection has read, until another connection writes:
// then it drops them all. With one connection for all writes the upper pages of each
// index stay, and those of the accounts that write often.
const (
	writeCacheKB  = 32000
	keepWriteConn = time.Minute // without a write; then it's closed, and its memory given back
	ownLimit      = -1
)

// writeConnector opens the connection for writers.
type writeConnector struct{ *sqliteConnector }

func (c writeConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.sqliteConnector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	c.pool.writeLimit.Store(ownLimit)
	if _, err := conn.(driver.ExecerContext).ExecContext(ctx, "PRAGMA cache_size=-"+strconv.Itoa(writeCacheKB), nil); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// Close does nothing: sqliteConnector's closes the pool that this one is for.
func (c writeConnector) Close() error { return nil }

// writeDB returns the pool that a writer takes its connection from. Its caller has
// the turn. It is DB for a database in memory, where another connection may have
// another database, and where the number of connections is limited: that holds for
// writers too then.
func (p *SQLitePool) writeDB(ctx context.Context) *sql.DB {
	if p.writes == nil || p.DB.Stats().MaxOpenConnections > 0 {
		return p.DB
	}
	if !p.writesKnown {
		file, err := databaseFile(ctx, p.writes)
		if err != nil {
			return p.DB // ask again next time
		}
		p.writesKnown = true
		if file == "" {
			p.writes = nil
			return p.DB
		}
	}
	return p.writes
}

// take waits for the turn. Whoever asks first gets it first. If the disk doesn't
// keep up, it waits for that first. That time doesn't count towards maxWait: under
// more load than the disk can take, writes are slow but don't fail.
func (p *SQLitePool) take(ctx context.Context) error {
	if p.brake.on.Load() {
		if err := p.brake.wait(ctx); err != nil {
			return err
		}
	}
	return p.takeTurn(ctx)
}

func (p *SQLitePool) takeTurn(ctx context.Context) error {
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
	if p.rest != nil {
		p.rest.Reset(keepWriteConn)
	}
	p.brake.turns.Add(1)
	p.wake()
	select {
	case p.fresh <- struct{}{}:
	default:
	}
	if p.brake.stale() {
		_, _, _ = p.look(context.Background()) // KeepCheckpointed reports what is wrong
	}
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

// journalMode matches what turns the WAL on. The connection that does it knows of the
// WAL at once, and others that are open when they read next. A checkpoint isn't a read.
// So one of DB does it, which has only one then.
var journalMode = regexp.MustCompile(`(?i)^\s*PRAGMA\s+journal_mode\b`)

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
	on := p.DB
	if !journalMode.MatchString(query) {
		on = p.writeDB(ctx)
	}
	conn, err := on.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := p.limitCommit(ctx, conn); err != nil {
		return nil, err
	}
	return conn.ExecContext(ctx, query, args...)
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// limitCommit sets from which length of the WAL on the commit of a writer copies it. Each
// writer has to call it before it commits, on its connection.
//
// Commits leave a long WAL to KeepCheckpointed. It can still get past their
// limit, when a read was open for long. Once that ends, the next commit would copy all
// of it, and every writer wait for that.
//
// With synchronous=FULL their limit is low, and they always leave the WAL to it.
//
// The connection keeps the setting. So once KeepCheckpointed has stopped, each writer
// puts the limit back: nobody else copies the WAL then.
func (p *SQLitePool) limitCommit(ctx context.Context, conn execer) error {
	pages := p.commitPages.Load()
	if p.kept.Load() {
		if !p.brake.long.Load() && !p.full.Load() {
			return nil
		}
		pages = 0
	} else if pages == 0 {
		return nil
	}
	own := p.writesKnown && p.writeDB(ctx) == p.writes
	if own && p.writeLimit.Load() == pages {
		return nil
	}
	if _, err := conn.ExecContext(ctx, "PRAGMA wal_autocheckpoint="+strconv.FormatInt(pages, 10)); err != nil {
		return err
	}
	if own {
		p.writeLimit.Store(pages)
	}
	return nil
}

func (p *SQLitePool) BeginTx(ctx context.Context, opts *sql.TxOptions) (gorm.ConnPool, error) {
	if err := p.take(ctx); err != nil {
		return nil, err
	}
	tx, err := p.writeDB(ctx).BeginTx(ctx, opts)
	if err != nil {
		p.end()
		return nil, err
	}
	if err := p.limitCommit(ctx, tx); err != nil {
		_ = tx.Rollback()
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
	start := time.Now()
	err := t.Tx.Commit()
	if err == nil {
		t.pool.timed(time.Since(start))
	}
	return err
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
