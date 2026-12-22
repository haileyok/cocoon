package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"io"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gorm.io/gorm"
)

// sqlRecorder records every statement a server sends to its database,
// including BEGIN, COMMIT and savepoints, by sitting between database/sql and
// the real driver. gorm's callbacks miss transaction control and the rows a
// query returns, and see only statements built through gorm.
type sqlRecorder struct {
	mu    sync.Mutex
	stmts []recordedStmt
	conns atomic.Int64
	txs   atomic.Int64
}

// recordedStmt is one round trip to the database.
type recordedStmt struct {
	SQL      string        `json:"sql"`  // as sent
	Norm     string        `json:"norm"` // with lists and generated names folded
	Kind     string        `json:"kind"` // select, insert, update, delete, begin, commit, rollback, savepoint, release, other
	Tables   []string      `json:"tables,omitempty"`
	Tx       int64         `json:"tx,omitempty"` // transaction number, 0 outside one
	Rows     int64         `json:"rows"`         // returned by a query, changed by a write
	Bytes    int64         `json:"bytes"`        // of text and blob values returned
	ArgBytes int64         `json:"argBytes"`     // of text and blob values bound
	Nanos    time.Duration `json:"nanos"`
	Site     []string      `json:"site,omitempty"` // calling cocoon functions, innermost first
	// Request is false for statements from background goroutines.
	Request bool `json:"request"`
	args    []driver.NamedValue
	stack   []string // as Site, but all of them
}

func (s recordedStmt) isWrite() bool {
	switch s.Kind {
	case "insert", "update", "delete":
		return true
	}
	return false
}

// recordSQL replaces gdb's connection pool with one that records into the
// returned recorder. dsn must name the database gdb has open.
func recordSQL(t *testing.T, gdb *gorm.DB, dsn string) *sqlRecorder {
	t.Helper()
	old, err := gdb.DB()
	if err != nil {
		t.Fatal(err)
	}
	r := &sqlRecorder{}
	pool := sql.OpenDB(&recConnector{drv: old.Driver(), dsn: dsn, rec: r})
	configureSQLitePool(pool)
	gdb.ConnPool = pool
	gdb.Statement.ConnPool = pool
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pool.Close() })
	return r
}

// take returns what was recorded since the last call.
func (r *sqlRecorder) take() []recordedStmt {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.stmts
	r.stmts = nil
	return out
}

// stmt describes a statement c has just run.
func (r *sqlRecorder) stmt(c *recConn, query string, args []driver.NamedValue, start time.Time, rows int64) *recordedStmt {
	s := &recordedStmt{SQL: query, Norm: normalizeSQL(query), Tx: c.tx, Rows: rows, Nanos: time.Since(start), args: args}
	s.Kind = sqlKind(s.Norm)
	if !s.isWrite() {
		s.Rows = 0 // SQLite reports the last write's count
	}
	s.Tables = sqlTables(s.Norm)
	s.stack, s.Request = callSite()
	s.Site = s.stack[:min(len(s.stack), 4)]
	for _, a := range args {
		s.ArgBytes += valueBytes(a.Value)
	}
	return s
}

func (r *sqlRecorder) push(s *recordedStmt) {
	r.mu.Lock()
	r.stmts = append(r.stmts, *s)
	r.mu.Unlock()
}

func valueBytes(v any) int64 {
	switch v := v.(type) {
	case []byte:
		return int64(len(v))
	case string:
		return int64(len(v))
	}
	return 0
}

var (
	sqlPlaceholderList = regexp.MustCompile(`\( ?(?:\?|\$\d+)(?:,\s*(?:\?|\$\d+))+\)`)
	sqlRowList         = regexp.MustCompile(`(\(\?\.\.\))(?:,\s*\(\?\.\.\))+`)
	sqlNumbered        = regexp.MustCompile(`\$\d+`)
	sqlSavepoint       = regexp.MustCompile(`(?i)^(savepoint|rollback to savepoint|release savepoint) \S+`)
	sqlSpace           = regexp.MustCompile(`\s+`)
	sqlTable           = regexp.MustCompile("(?i)\\b(?:from|join|into|update)\\s+[\"`]?([a-z_][a-z0-9_]*)[\"`]?")
)

// normalizeSQL folds what varies between executions of one statement: the
// lengths of placeholder lists, gorm's savepoint names, and whitespace.
func normalizeSQL(q string) string {
	q = strings.TrimSpace(sqlSpace.ReplaceAllString(q, " "))
	q = sqlPlaceholderList.ReplaceAllString(q, "(?..)")
	q = sqlRowList.ReplaceAllString(q, "$1..")
	q = sqlNumbered.ReplaceAllString(q, "?")
	q = sqlSavepoint.ReplaceAllString(q, "$1 sp")
	return q
}

func sqlKind(q string) string {
	word, _, _ := strings.Cut(strings.ToLower(q), " ")
	switch word {
	case "select", "insert", "update", "delete", "begin", "commit", "rollback", "savepoint", "release":
		return word
	case "with":
		return "select"
	}
	return "other"
}

func sqlTables(q string) []string {
	var out []string
	for _, m := range sqlTable.FindAllStringSubmatch(q, -1) {
		name := strings.ToLower(m[1])
		if name == "set" || name == "select" || slices.Contains(out, name) {
			continue
		}
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// callSite names the cocoon functions on the calling goroutine's stack, innermost
// first, and tells whether it is serving an HTTP request.
func callSite() (site []string, request bool) {
	pcs := make([]uintptr, 96)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(4, pcs)])
	for {
		f, more := frames.Next()
		if strings.HasSuffix(f.Function, "echo/v4.(*Echo).ServeHTTP") {
			request = true
		}
		name, ok := strings.CutPrefix(f.Function, "github.com/haileyok/cocoon/")
		if ok && !strings.HasSuffix(f.File, "_test.go") && !strings.Contains(name, "internal/db.(*DB)") {
			site = append(site, strings.TrimPrefix(name, "server.")+" "+filepath.Base(f.File)+":"+strconv.Itoa(f.Line))
		}
		if !more {
			return site, request
		}
	}
}

// The driver wrapper. Both mattn/go-sqlite3 and pgx implement the context
// interfaces, so a connection that does not is a test failure, not a fallback.

type recConnector struct {
	drv driver.Driver
	dsn string
	rec *sqlRecorder
}

func (c *recConnector) Driver() driver.Driver { return c.drv }

func (c *recConnector) Connect(context.Context) (driver.Conn, error) {
	inner, err := c.drv.Open(c.dsn)
	if err != nil {
		return nil, err
	}
	return &recConn{Conn: inner, rec: c.rec, id: c.rec.conns.Add(1)}, nil
}

type recConn struct {
	driver.Conn
	rec *sqlRecorder
	id  int64
	tx  int64
}

func (c *recConn) ResetSession(ctx context.Context) error {
	if r, ok := c.Conn.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (c *recConn) IsValid() bool {
	if v, ok := c.Conn.(driver.Validator); ok {
		return v.IsValid()
	}
	return true
}

func (c *recConn) CheckNamedValue(v *driver.NamedValue) error {
	if ch, ok := c.Conn.(driver.NamedValueChecker); ok {
		return ch.CheckNamedValue(v)
	}
	return driver.ErrSkip
}

func (c *recConn) ExecContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Result, error) {
	start := time.Now()
	res, err := c.Conn.(driver.ExecerContext).ExecContext(ctx, q, args)
	var n int64
	if err == nil && res != nil {
		n, _ = res.RowsAffected()
	}
	c.rec.push(c.rec.stmt(c, q, args, start, n))
	return res, err
}

func (c *recConn) QueryContext(ctx context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	start := time.Now()
	rows, err := c.Conn.(driver.QueryerContext).QueryContext(ctx, q, args)
	s := c.rec.stmt(c, q, args, start, 0)
	if err != nil {
		c.rec.push(s)
		return nil, err
	}
	return &recRows{Rows: rows, rec: c.rec, s: s, start: start}, nil
}

func (c *recConn) PrepareContext(ctx context.Context, q string) (driver.Stmt, error) {
	return c.Conn.(driver.ConnPrepareContext).PrepareContext(ctx, q)
}

func (c *recConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	start := time.Now()
	tx, err := c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	c.tx = c.rec.txs.Add(1)
	c.rec.push(c.rec.stmt(c, "BEGIN", nil, start, 0))
	return &recTx{Tx: tx, c: c}, nil
}

type recTx struct {
	driver.Tx
	c *recConn
}

func (t *recTx) end(q string, fn func() error) error {
	start := time.Now()
	err := fn()
	t.c.rec.push(t.c.rec.stmt(t.c, q, nil, start, 0))
	t.c.tx = 0
	return err
}

func (t *recTx) Commit() error   { return t.end("COMMIT", t.Tx.Commit) }
func (t *recTx) Rollback() error { return t.end("ROLLBACK", t.Tx.Rollback) }

// recRows counts the rows a query returns, and records it when they close.
type recRows struct {
	driver.Rows
	rec   *sqlRecorder
	s     *recordedStmt
	start time.Time
	once  sync.Once
}

func (r *recRows) Next(dest []driver.Value) error {
	err := r.Rows.Next(dest)
	if err == nil {
		r.s.Rows++
		for _, v := range dest {
			r.s.Bytes += valueBytes(v)
		}
	} else if err != io.EOF {
		r.s.Rows = -1
	}
	return err
}

func (r *recRows) Close() error {
	err := r.Rows.Close()
	r.once.Do(func() {
		r.s.Nanos = time.Since(r.start)
		r.rec.push(r.s)
	})
	return err
}
