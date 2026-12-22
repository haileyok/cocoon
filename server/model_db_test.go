package server

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/provider"
)

// The model tests' databases: production's drivers and connection settings,
// behind a wrapper that can fail or interrupt any one statement.

type faultMode int

const (
	faultNone faultMode = iota
	// faultError fails the statement without running it.
	faultError
	// faultCancel cancels the request's context just before the statement.
	faultCancel
	// faultCancelAfter cancels it just after the statement succeeded.
	faultCancelAfter
	// faultStop stops the server just before the statement: none goes through
	// any more, as after a crash.
	faultStop
	// faultLostAck runs the statement and then reports a failure, as when a
	// connection drops before the server's answer arrives. Only a COMMIT on
	// Postgres can really do this.
	faultLostAck
)

func (m faultMode) String() string {
	return [...]string{"none", "error", "cancel", "cancel-after", "stop", "lost-ack"}[m]
}

var errInjected = errors.New("injected database failure")

// dbFaults counts the statements run on one database and fails one of them.
type dbFaults struct {
	mu     sync.Mutex
	on     bool
	n      int // statements since arm
	at     int
	mode   faultMode
	cancel context.CancelFunc
	// hook, when set, runs before every statement.
	hook  func(query string)
	fired string // the statement that failed
	log   []string
}

// arm starts counting, and fails statement number at (from 0) with mode.
func (f *dbFaults) arm(at int, mode faultMode, cancel context.CancelFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.on, f.n, f.at, f.mode, f.cancel, f.fired, f.log = true, 0, at, mode, cancel, "", nil
}

// disarm stops and returns the statements seen and the one that failed.
func (f *dbFaults) disarm() (log []string, fired string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.on = false
	return f.log, f.fired
}

// run runs one statement under the armed fault.
func (f *dbFaults) run(query string, stmt func() error) error {
	f.mu.Lock()
	hook, mode, cancel := f.hook, faultNone, f.cancel
	if f.on {
		f.log = append(f.log, query)
		if f.n == f.at {
			mode = f.mode
			if mode != faultNone {
				f.fired = query
			}
		}
		f.n++
	}
	f.mu.Unlock()
	if hook != nil {
		hook(query)
	}
	switch mode {
	case faultError:
		return errInjected
	case faultCancel, faultStop:
		cancel()
		// database/sql rolls a transaction back in the background once its
		// context is done. Give it the chance to run first, sometimes.
		time.Sleep(50 * time.Microsecond)
	}
	if err := stmt(); err != nil {
		return err
	}
	switch mode {
	case faultCancelAfter:
		cancel()
	case faultLostAck:
		return errInjected
	}
	return nil
}

// faultConnector opens connections of an inner driver and wraps them.
type faultConnector struct {
	open   func(context.Context) (driver.Conn, error)
	drv    driver.Driver
	faults *dbFaults
}

func (c *faultConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.open(ctx)
	if err != nil {
		return nil, err
	}
	return &faultConn{Conn: conn, faults: c.faults}, nil
}

func (c *faultConnector) Driver() driver.Driver { return c.drv }

type faultConn struct {
	driver.Conn
	faults *dbFaults
}

func (c *faultConn) BeginTx(ctx context.Context, opts driver.TxOptions) (tx driver.Tx, err error) {
	err = c.faults.run("BEGIN", func() error {
		tx, err = c.Conn.(driver.ConnBeginTx).BeginTx(ctx, opts)
		return err
	})
	if err != nil {
		if tx != nil {
			_ = tx.Rollback()
		}
		return nil, err
	}
	return &faultTx{tx, c.faults}, nil
}

func (c *faultConn) PrepareContext(ctx context.Context, query string) (driver.Stmt, error) {
	stmt, err := c.Conn.(driver.ConnPrepareContext).PrepareContext(ctx, query)
	if err != nil {
		return nil, err
	}
	return &faultStmt{stmt, query, c.faults}, nil
}

func (c *faultConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (res driver.Result, err error) {
	err = c.faults.run(query, func() error {
		res, err = c.Conn.(driver.ExecerContext).ExecContext(ctx, query, args)
		return err
	})
	return res, err
}

func (c *faultConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (rows driver.Rows, err error) {
	err = c.faults.run(query, func() error {
		rows, err = c.Conn.(driver.QueryerContext).QueryContext(ctx, query, args)
		return err
	})
	if err != nil && rows != nil {
		_ = rows.Close()
		rows = nil
	}
	return rows, err
}

func (c *faultConn) Ping(ctx context.Context) error {
	if p, ok := c.Conn.(driver.Pinger); ok {
		return p.Ping(ctx)
	}
	return nil
}

func (c *faultConn) ResetSession(ctx context.Context) error {
	if r, ok := c.Conn.(driver.SessionResetter); ok {
		return r.ResetSession(ctx)
	}
	return nil
}

func (c *faultConn) CheckNamedValue(v *driver.NamedValue) error {
	if ch, ok := c.Conn.(driver.NamedValueChecker); ok {
		return ch.CheckNamedValue(v)
	}
	return driver.ErrSkip
}

type faultStmt struct {
	driver.Stmt
	query  string
	faults *dbFaults
}

func (s *faultStmt) ExecContext(ctx context.Context, args []driver.NamedValue) (res driver.Result, err error) {
	err = s.faults.run(s.query, func() error {
		res, err = s.Stmt.(driver.StmtExecContext).ExecContext(ctx, args)
		return err
	})
	return res, err
}

func (s *faultStmt) QueryContext(ctx context.Context, args []driver.NamedValue) (rows driver.Rows, err error) {
	err = s.faults.run(s.query, func() error {
		rows, err = s.Stmt.(driver.StmtQueryContext).QueryContext(ctx, args)
		return err
	})
	return rows, err
}

type faultTx struct {
	driver.Tx
	faults *dbFaults
}

func (t *faultTx) Commit() error {
	ran := false
	err := t.faults.run("COMMIT", func() error { ran = true; return t.Tx.Commit() })
	if err != nil && !ran {
		// A failed COMMIT leaves nothing behind: SQLite's driver rolls back
		// itself, and Postgres answers it with a rollback.
		_ = t.Tx.Rollback()
	}
	return err
}

// modelBackends are the databases the model tests run on. Postgres needs
// COCOON_TEST_POSTGRES_URL.
func modelBackends() []string {
	if os.Getenv("COCOON_TEST_POSTGRES_URL") == "" {
		return []string{"sqlite"}
	}
	return []string{"sqlite", "postgres"}
}

// eachBackend runs fn as a subtest per database.
func eachBackend(t *testing.T, fn func(t *testing.T, backend string)) {
	for _, backend := range []string{"sqlite", "postgres"} {
		t.Run(backend, func(t *testing.T) {
			if backend == "postgres" && os.Getenv("COCOON_TEST_POSTGRES_URL") == "" {
				t.Skip("set COCOON_TEST_POSTGRES_URL to a disposable PostgreSQL database")
			}
			fn(t, backend)
		})
	}
}

// modelTables are the tables production migrates, in no special order.
func modelTables() []any {
	return []any{
		&models.Actor{}, &models.Repo{}, &models.PendingSignup{}, &models.AccountDeletion{}, &models.UnfinishedImport{}, &models.Lexicon{}, &models.InviteCode{}, &models.InviteCodeUse{}, &models.Takedown{}, &models.Token{}, &models.RefreshToken{},
		&models.Session{}, &models.SessionRefreshToken{}, &models.AppPassword{},
		&models.Block{}, &models.RecentBlocks{}, &models.RepeatedRecord{}, &models.Record{}, &models.PublicBlobRef{}, &models.PublicBlobIndex{}, &models.Blob{},
		&models.BlobPart{}, &models.ReservedKey{}, &models.TwoFactorCredential{}, &models.TwoFactorBackupCode{},
		&provider.OauthToken{}, &provider.OauthUsedRefreshToken{}, &provider.OauthAuthorizationRequest{},
		&models.EventRecord{},
	}
}

func migrateModelDB(g *gorm.DB) error {
	if err := g.AutoMigrate(modelTables()...); err != nil {
		return err
	}
	if err := migrateBacklinks(g, discardLogger()); err != nil {
		return err
	}
	return migrateSpaceTables(g, discardLogger())
}

// modelGormConfig returns a new config each time: gorm.Open keeps and changes it.
func modelGormConfig() *gorm.Config {
	return &gorm.Config{Logger: gormlogger.Default.LogMode(gormlogger.Silent)}
}

// modelDB is one test database and its fault injector.
type modelDB struct {
	backend string
	path    string // SQLite file, or Postgres schema
	gdb     *gorm.DB
	pool    *sql.DB
	faults  *dbFaults
}

func (m *modelDB) wrap() *db.DB { return db.NewDB(m.gdb) }
func (m *modelDB) close()       { _ = m.pool.Close() }

// sqliteTemplate is a migrated, empty SQLite database. Each world starts from
// a copy: migrating takes longer than most sequences.
var sqliteTemplate = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "cocoon-model-template-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	m, err := openModelSQLite(filepath.Join(dir, "template.db"))
	if err != nil {
		return nil, err
	}
	if err := migrateModelDB(m.gdb); err != nil {
		return nil, err
	}
	if err := m.gdb.Exec("PRAGMA wal_checkpoint(TRUNCATE)").Error; err != nil {
		return nil, err
	}
	m.close()
	return os.ReadFile(filepath.Join(dir, "template.db"))
})

// openModelSQLite opens path as New does, through the fault injector.
func openModelSQLite(path string) (*modelDB, error) {
	probe, err := sql.Open(SQLiteDriverName, "")
	if err != nil {
		return nil, err
	}
	drv := probe.Driver()
	_ = probe.Close()
	m := &modelDB{backend: "sqlite", path: path, faults: &dbFaults{}}
	m.pool = sql.OpenDB(&faultConnector{
		open:   func(context.Context) (driver.Conn, error) { return drv.Open(sqliteDSN(path, false)) },
		drv:    drv,
		faults: m.faults,
	})
	configureSQLitePool(m.pool)
	if m.gdb, err = gorm.Open(sqlite.New(sqlite.Config{Conn: m.pool}), modelGormConfig()); err != nil {
		return nil, err
	}
	return m, m.gdb.Exec("PRAGMA journal_mode=WAL").Error
}

func newModelSQLite(dir string) (*modelDB, error) {
	template, err := sqliteTemplate()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "cocoon.db")
	if err := os.WriteFile(path, template, 0o600); err != nil {
		return nil, err
	}
	return openModelSQLite(path)
}

var pgSchemaSeq atomic.Int64

// pgURL is COCOON_TEST_POSTGRES_URL with schema first on the search path.
func pgURL(schema string) (string, error) {
	u, err := url.Parse(os.Getenv("COCOON_TEST_POSTGRES_URL"))
	if err != nil {
		return "", err
	}
	q := u.Query()
	if schema != "" {
		q.Set("search_path", schema)
	}
	// The tests kill cocoon, never Postgres, so nothing depends on its fsyncs,
	// and they were most of the run time.
	q.Set("synchronous_commit", "off")
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// newModelPostgres creates and migrates a schema, dropped when t ends.
func newModelPostgres(t testing.TB) (*modelDB, error) {
	adminURL, err := pgURL("")
	if err != nil {
		return nil, err
	}
	admin, err := sql.Open("pgx", adminURL)
	if err != nil {
		return nil, err
	}
	schema := fmt.Sprintf("model_%d_%d", os.Getpid(), pgSchemaSeq.Add(1))
	if _, err := admin.Exec("CREATE SCHEMA " + schema); err != nil {
		return nil, err
	}
	m, err := openModelPostgres(schema)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() {
		m.close()
		if _, err := admin.Exec("DROP SCHEMA " + schema + " CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
		_ = admin.Close()
	})
	return m, migrateModelDB(m.gdb)
}

// openModelPostgres connects to an existing schema through the fault
// injector.
func openModelPostgres(schema string) (*modelDB, error) {
	dsn, err := pgURL(schema)
	if err != nil {
		return nil, err
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	config.RuntimeParams["application_name"] = fmt.Sprintf("%s_%d", schema, os.Getpid())
	inner := stdlib.GetConnector(*config)
	m := &modelDB{backend: "postgres", path: schema, faults: &dbFaults{}}
	m.pool = sql.OpenDB(&faultConnector{open: inner.Connect, drv: inner.Driver(), faults: m.faults})
	m.pool.SetMaxOpenConns(32)
	m.gdb, err = gorm.Open(postgres.New(postgres.Config{Conn: m.pool}), modelGormConfig())
	return m, err
}

// empty removes every row, so worlds can share one Postgres schema.
func (m *modelDB) empty() error {
	var tables []string
	if err := m.gdb.Raw("SELECT tablename FROM pg_tables WHERE schemaname = current_schema()").Scan(&tables).Error; err != nil {
		return err
	}
	// DELETE, because TRUNCATE makes new files for every table and index. In
	// order, because blob_parts refers to blobs.
	slices.Sort(tables)
	for i, table := range tables {
		tables[i] = fmt.Sprintf("DELETE FROM %q", table)
	}
	return m.gdb.Exec("DO $$ BEGIN " + strings.Join(tables, "; ") + "; END $$").Error
}
