// Package sqliteread runs the queries that cocoon answers most requests with.
//
// Through database/sql and the driver, a query costs a call into C for each
// argument, each row and the columns of each row, and Go values for all of
// them. Here it is one call: it binds the arguments, steps through the rows and
// copies them into one buffer. For a page of 50 records that is the largest
// part of the request.
//
// A Pool has connections of its own, through the same SQLite library as the
// driver. They only read. Each query is a read transaction that starts with it
// and has ended when it returns, so it sees every commit before it, and none
// keeps the WAL from starting over. For answers that are too large for that there is
// Stream.
package sqliteread

/*
#cgo noescape cocoon_read_query
#cgo nocallback cocoon_read_query
#cgo noescape cocoon_read_more
#cgo nocallback cocoon_read_more
#cgo noescape cocoon_read_some
#cgo nocallback cocoon_read_some
#cgo darwin LDFLAGS: -Wl,-undefined,dynamic_lookup
#include "sqliteread.h"
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/mattn/go-sqlite3" // defines SQLite's functions
)

func init() {
	if name := C.cocoon_read_missing(); name != nil {
		panic("sqliteread: the SQLite library has no " + C.GoString(name))
	}
}

// ErrTooLarge is the error for an answer larger than MaxBytes.
var ErrTooLarge = fmt.Errorf("query returned more than %d MB", MaxBytes>>20)

// ErrOpen wraps the error of a connection that could not be opened. The query
// did not run.
var ErrOpen = errors.New("opening a read connection")

// ErrClosed is the error after Close, also wrapped in ErrOpen.
var errClosed = errors.New("the pool is closed")

// Error is what SQLite reports, with its own message. errors.As finds the
// driver's sqlite3.Error in it, as in the errors of other queries.
type Error struct {
	Err sqlite3.Error
	Msg string
}

func (e *Error) Error() string { return e.Msg }
func (e *Error) Unwrap() error { return e.Err }

// Query is a statement that each connection prepares once. Make one for each
// statement of the program, not for each request: they are never forgotten.
type Query struct {
	sql string
	id  int
}

var queries struct {
	sync.Mutex
	all []*Query // by id
}

// NewQuery returns a Query. Its placeholders are all plain question marks.
func NewQuery(sql string) *Query {
	queries.Lock()
	defer queries.Unlock()
	q := &Query{sql: sql, id: len(queries.all)}
	queries.all = append(queries.all, q)
	return q
}

// Queries returns every query of the program, so that a test can check that
// each one uses an index.
func Queries() []*Query {
	queries.Lock()
	defer queries.Unlock()
	return slices.Clone(queries.all)
}

func (q *Query) SQL() string { return q.sql }

const (
	// maxConns is how many queries can run at once. More than there are
	// CPUs, since a query that waits for the disk needs none.
	maxConns = 64
	// keepConns is how many connections stay open when nothing happens. An
	// idle one takes up to 2 MB for SQLite's page cache.
	keepConns = 4
	// idleTime is how long the others stay.
	idleTime = 30 * time.Second
	// aheadCachePages is SQLite's page cache of a connection that reads ahead: room
	// for the upper pages of a large table.
	aheadCachePages = 64
	// streamCachePages is that of one that streams, which hardly comes to a page twice.
	streamCachePages = 256

	busyTimeout = 10 * time.Second
)

// Pool is a pool of connections to one database file.
type Pool struct {
	path  string
	sem   chan struct{} // holds one for each connection in use
	keep  int           // keepConns
	cache C.int         // of each connection, in pages; 0 for the usual size

	mu       sync.Mutex
	mapping  *Mapping // which connections read from, or nil
	idle     []*conn  // the last one used is the last
	closed   bool
	sweeping bool
}

// NewPool returns a pool for the database file. It opens nothing yet.
func NewPool(path string) *Pool {
	return &Pool{path: path, sem: make(chan struct{}, maxConns), keep: keepConns}
}

// NewAheadPool returns a pool of up to n connections for queries that only have the
// system read pages which others need soon. They take little memory, and none stays open
// when nothing happens.
func NewAheadPool(path string, n int) *Pool {
	return &Pool{path: path, sem: make(chan struct{}, n), cache: aheadCachePages}
}

// ReadFrom has the pool's connections read from m, a Mapping of its file.
func (p *Pool) ReadFrom(m *Mapping) {
	p.mu.Lock()
	idle := p.idle
	p.idle, p.mapping = nil, m // put closes the others
	p.mu.Unlock()
	for _, c := range idle {
		c.close()
	}
}

// NewStreamPool returns a pool for up to n streams at once. A connection takes little more
// than 1 MB at most.
func NewStreamPool(path string, n int) *Pool {
	return &Pool{path: path, sem: make(chan struct{}, n), keep: keepConns, cache: streamCachePages}
}

type conn struct {
	r     *C.cocoon_reader
	m     *Mapping
	late  bool              // c was opened after a page of m couldn't be read
	stmts []*C.sqlite3_stmt // by Query.id
	used  time.Time
	ended chan struct{} // the context's function has run
}

func (p *Pool) get(ctx context.Context) (*conn, error) {
	select {
	case p.sem <- struct{}{}:
	default:
		select {
		case p.sem <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return p.connect()
}

// connect returns a connection for a caller that has a place in sem.
func (p *Pool) connect() (*conn, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		<-p.sem
		return nil, fmt.Errorf("%w: %w", ErrOpen, errClosed)
	}
	for n := len(p.idle); n > 0; n-- {
		c := p.idle[n-1]
		p.idle[n-1] = nil
		p.idle = p.idle[:n-1]
		if c.failed() {
			c.close()
			continue
		}
		p.mu.Unlock()
		return c, nil
	}
	m := p.mapping
	p.mu.Unlock()
	c, err := open(p.path, m, p.cache)
	if err != nil {
		<-p.sem
		return nil, fmt.Errorf("%w: %w", ErrOpen, err)
	}
	return c, nil
}

// put takes c back, unless it is broken.
func (p *Pool) put(c *conn, broken bool) {
	p.mu.Lock()
	if broken || p.closed || c.m != p.mapping {
		p.mu.Unlock()
		c.close()
		<-p.sem
		return
	}
	c.used = time.Now()
	p.idle = append(p.idle, c)
	if len(p.idle) > p.keep && !p.sweeping {
		p.sweeping = true
		time.AfterFunc(idleTime, p.sweep)
	}
	p.mu.Unlock()
	<-p.sem
}

// InUse is how many connections are taken.
func (p *Pool) InUse() int { return len(p.sem) }

// sweep closes the connections that nobody used for a while.
func (p *Pool) sweep() {
	p.mu.Lock()
	n := 0
	for n < len(p.idle)-p.keep && time.Since(p.idle[n].used) >= idleTime {
		n++
	}
	old := append([]*conn(nil), p.idle[:n]...)
	rest := copy(p.idle, p.idle[n:])
	clear(p.idle[rest:])
	p.idle = p.idle[:rest]
	p.sweeping = len(p.idle) > p.keep
	if p.sweeping {
		time.AfterFunc(idleTime, p.sweep)
	}
	p.mu.Unlock()
	for _, c := range old {
		c.close()
	}
}

// Close closes the connections: those in use when their query ends.
func (p *Pool) Close() {
	p.mu.Lock()
	idle := p.idle
	p.idle, p.closed = nil, true
	p.mu.Unlock()
	for _, c := range idle {
		c.close()
	}
}

func open(path string, m *Mapping, cache C.int) (*conn, error) {
	name := C.CString(path)
	defer C.free(unsafe.Pointer(name))
	c := &conn{m: m, late: m.failed(), ended: make(chan struct{}, 1)}
	if rc := C.cocoon_read_open(name, m.c(), C.int(busyTimeout.Milliseconds()), cache, &c.r); rc != C.SQLITE_OK {
		err := c.error(rc)
		c.close()
		return nil, err
	}
	return c, nil
}

func (c *conn) close() {
	for _, st := range c.stmts {
		C.sqlite3_finalize(st)
	}
	C.cocoon_read_close(c.r)
}

// error is the last call's error, which returned rc.
func (c *conn) error(rc C.int) error {
	e := &Error{Err: sqlite3.Error{Code: sqlite3.ErrNo(rc & 0xff), ExtendedCode: sqlite3.ErrNoExtended(rc)}}
	// The message belongs to the call, unless the error is this package's.
	if c.r != nil && c.r.db != nil && C.sqlite3_extended_errcode(c.r.db) == rc {
		e.Msg = C.GoString(C.sqlite3_errmsg(c.r.db))
		if code := e.Err.Code; code == sqlite3.ErrCantOpen || code == sqlite3.ErrIoErr {
			e.Err.SystemErrno = syscall.Errno(C.sqlite3_system_errno(c.r.db))
		}
	} else {
		e.Msg = C.GoString(C.sqlite3_errstr(rc))
	}
	return e
}

// Query runs q and returns all its rows. It ends early, with the context's
// error, when ctx does. An error that wraps ErrOpen means that q did not run.
func (p *Pool) Query(ctx context.Context, q *Query, args ...any) (*Rows, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r := newRows()
	for {
		var err error
		r.buf = r.buf[:0]
		for _, a := range args {
			if r.buf, err = appendValue(r.buf, a); err != nil {
				r.Close()
				return nil, err
			}
		}
		c, err := p.get(ctx)
		if err != nil {
			r.Close()
			return nil, err
		}
		broken, err := c.query(ctx, r, q)
		void := c.failed()
		p.put(c, broken || void)
		c.m.tell()
		if void { // whatever it says
			continue
		}
		if err == nil {
			return r, nil
		}
		r.Close()
		return nil, err
	}
}

// query runs q with the arguments in r and puts the rows there.
func (c *conn) query(ctx context.Context, r *Rows, q *Query) (broken bool, err error) {
	st, err := c.prepare(q)
	if err != nil {
		return false, err
	}
	narg := len(r.buf)
	if err := c.setArgs(r.buf); err != nil {
		return false, err
	}

	if ctx.Done() != nil {
		defer c.stopWith(ctx)()
	}

	buf := r.buf[:cap(r.buf)]
	var res C.cocoon_result
	rc := C.cocoon_read_query(c.r, st, C.int64_t(narg), (*C.uchar)(unsafe.Pointer(&buf[0])), C.int64_t(len(buf)), &res)
	for rc == C.READ_FULL {
		if len(buf) >= MaxBytes {
			C.cocoon_read_end(st)
			return false, ErrTooLarge
		}
		more := make([]byte, min(4*len(buf), MaxBytes))
		copy(more, buf[:res.len])
		buf = more
		rc = C.cocoon_read_more(st, (*C.uchar)(unsafe.Pointer(&buf[0])), C.int64_t(len(buf)), &res)
	}
	if rc != C.SQLITE_OK {
		err := c.error(rc)
		if rc&0xff == C.int(sqlite3.ErrInterrupt) && ctx.Err() != nil {
			return false, ctx.Err()
		}
		// Whatever it was, a new connection doesn't have it in memory.
		return true, err
	}
	r.buf, r.n = buf[:res.len], int(res.rows)
	return false, nil
}

// stopWith ends what runs on c when ctx does. The function it returns has to be called
// when nothing runs any more.
func (c *conn) stopWith(ctx context.Context) func() {
	stop := (*int32)(unsafe.Pointer(&c.r.stop))
	ended := c.ended
	cancel := context.AfterFunc(ctx, func() {
		atomic.StoreInt32(stop, 1)
		ended <- struct{}{}
	})
	return func() {
		if !cancel() {
			<-ended // or it would end the next query
			atomic.StoreInt32(stop, 0)
		}
	}
}

// prepare returns q's statement on c.
func (c *conn) prepare(q *Query) (*C.sqlite3_stmt, error) {
	if q.id < len(c.stmts) && c.stmts[q.id] != nil {
		return c.stmts[q.id], nil
	}
	sql := C.CString(q.sql)
	defer C.free(unsafe.Pointer(sql))
	var st *C.sqlite3_stmt
	if rc := C.cocoon_read_prepare(c.r, sql, C.int(len(q.sql)), &st); rc != C.SQLITE_OK {
		return nil, c.error(rc)
	}
	if st == nil || C.sqlite3_stmt_readonly(st) == 0 {
		C.sqlite3_finalize(st)
		return nil, errors.New("sqliteread: not a query: " + q.sql)
	}
	if q.id >= len(c.stmts) {
		c.stmts = append(c.stmts, make([]*C.sqlite3_stmt, q.id+1-len(c.stmts))...)
	}
	c.stmts[q.id] = st
	return st, nil
}

// recompiled is how often SQLite has compiled q again on c. Tests can't use cgo.
func (c *conn) recompiled(q *Query) int { return int(C.cocoon_read_recompiled(c.stmts[q.id])) }

// setArgs copies the arguments to C's memory, where SQLite may read them
// between two calls.
func (c *conn) setArgs(args []byte) error {
	if n := C.int64_t(len(args)); n > c.r.arg_size {
		n = max(n, 1024)
		p := C.realloc(unsafe.Pointer(c.r.arg), C.size_t(n))
		if p == nil {
			return &Error{Err: sqlite3.Error{Code: sqlite3.ErrNomem}, Msg: "out of memory"}
		}
		c.r.arg, c.r.arg_size = (*C.uchar)(p), n
	}
	if len(args) > 0 {
		copy(unsafe.Slice((*byte)(unsafe.Pointer(c.r.arg)), len(args)), args)
	}
	return nil
}
