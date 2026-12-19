package db

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/haileyok/cocoon/internal/sqliteread"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func openDB(t *testing.T, dsn string, log *bytes.Buffer) (*DB, *SQLitePool) {
	t.Helper()
	pool, err := OpenSQLitePool("sqlite3", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	cfg := &gorm.Config{Logger: logger.Discard}
	if log != nil {
		cfg.Logger = logger.NewSlogLogger(slog.New(slog.NewTextHandler(log, nil)), logger.Config{LogLevel: logger.Warn, SlowThreshold: SlowQuery})
	}
	g, err := gorm.Open(sqlite.New(sqlite.Config{Conn: pool}), cfg)
	if err != nil {
		t.Fatal(err)
	}
	return NewDB(g), pool
}

const fileOptions = "?_busy_timeout=10000&_txlock=immediate&_journal_mode=WAL"

var readT = sqliteread.NewQuery("SELECT k, v FROM t WHERE k >= ? ORDER BY k")

func createT(t *testing.T, d *DB) {
	t.Helper()
	for _, q := range []string{"CREATE TABLE t (k INTEGER PRIMARY KEY, v)", "INSERT INTO t VALUES (1, 'one'), (2, x'00ff'), (3, NULL), (4, 4.5), (5, ''), (6, x'')"} {
		if err := d.Exec(t.Context(), q, nil).Error; err != nil {
			t.Fatal(err)
		}
	}
}

func readAllT(t *testing.T, d *DB) string {
	t.Helper()
	rows, err := d.ReadAll(t.Context(), readT, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		k, v := rows.Int(), rows.Bytes()
		out = append(out, fmt.Sprintf("%d %q %v", k, v, v == nil))
	}
	return strings.Join(out, ", ")
}

const wantT = `1 "one" false, 2 "\x00\xff" false, 3 "" true, 4 "4.5" false, 5 "" false, 6 "" false`

// TestReadAll: the rows are the same whichever way they came.
func TestReadAll(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct {
		name, dsn string
		reader    bool
	}{
		{"file", filepath.Join(dir, "a.db") + fileOptions, true},
		{"file name with odd characters", filepath.Join(dir, "a%20#b.db") + fileOptions, true},
		{"file URI", "file:" + filepath.Join(dir, "c.db") + fileOptions, true},
		{"memory", "file::memory:?cache=shared", false},
		{"named memory", "file:x?mode=memory&cache=shared", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, pool := openDB(t, c.dsn, nil)
			createT(t, d)
			if got := readAllT(t, d); got != wantT {
				t.Errorf("got  %s\nwant %s", got, wantT)
			}
			if got := pool.reader(t.Context()) != nil; got != c.reader {
				t.Errorf("has its own connections: %v", got)
			}
			err := d.Transaction(t.Context(), func(tx *DB) error {
				if err := tx.Exec(t.Context(), "INSERT INTO t VALUES (7, 'new')", nil).Error; err != nil {
					return err
				}
				if got, want := readAllT(t, tx), wantT+`, 7 "new" false`; got != want {
					t.Errorf("in the transaction: got  %s\nwant %s", got, want)
				}
				if c.reader {
					if got := readAllT(t, d); got != wantT {
						t.Errorf("outside it: got %s", got)
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if got, want := readAllT(t, d), wantT+`, 7 "new" false`; got != want {
				t.Errorf("after it: got  %s\nwant %s", got, want)
			}
		})
	}
}

// TestReadAllWithoutReader: the driver answers when no connection can be opened.
func TestReadAllWithoutReader(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a.db")
	d, pool := openDB(t, file+fileOptions, nil)
	createT(t, d)
	pool.reader(t.Context()) // the driver has a connection from now on, and this one none yet
	if err := os.Rename(file, file+".away"); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.reader(t.Context()).Query(t.Context(), readT, 1); err == nil {
		t.Fatal("opened a file that is gone")
	}
	if got := readAllT(t, d); got != wantT {
		t.Errorf("got %s", got)
	}
}

func TestReadAllCloses(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a.db")
	d, pool := openDB(t, file+fileOptions, nil)
	createT(t, d)
	readAllT(t, d)
	if err := pool.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReadAll(t.Context(), readT, 1); err == nil || !strings.Contains(err.Error(), "database is closed") {
		t.Errorf("after Close: %v", err)
	}
	// The last connection to close takes the WAL away.
	if _, err := os.Stat(file + "-wal"); !os.IsNotExist(err) {
		t.Errorf("a connection is left: %v", err)
	}
}

// ReadAhead reads with connections of its own, only where that can help, and they are
// closed with the database's.
func TestReadAhead(t *testing.T) {
	d, pool := openDB(t, "file:"+filepath.Join(t.TempDir(), "t.db")+fileOptions, nil)
	createT(t, d)
	rows, err := d.ReadAhead(t.Context(), readT, 3)
	if err != nil {
		t.Fatal(err)
	}
	if rows.Len() != 4 {
		t.Errorf("%d rows, want 4", rows.Len())
	}
	rows.Close()
	ahead := pool.ahead
	if err := pool.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := ahead.Query(t.Context(), readT, 3); !errors.Is(err, sqliteread.ErrOpen) {
		t.Errorf("after the database was closed: %v", err)
	}
	if rows, err := d.ReadAhead(t.Context(), readT, 3); rows != nil || err != nil {
		t.Errorf("after the database was closed: %v, %v", rows, err)
	}

	inMemory, _ := openDB(t, "file::memory:?cache=shared", nil)
	if rows, err := inMemory.ReadAhead(t.Context(), readT, 3); rows != nil || err != nil {
		t.Errorf("a database in memory: %v, %v", rows, err)
	}
}

func TestReadAllLogs(t *testing.T) {
	var log bytes.Buffer
	d, _ := openDB(t, filepath.Join(t.TempDir(), "a.db")+fileOptions, &log)
	createT(t, d)
	readAllT(t, d)
	if log.Len() != 0 {
		t.Errorf("logged a good query: %s", &log)
	}
	if _, err := d.ReadAll(t.Context(), sqliteread.NewQuery("SELECT absent FROM t")); err == nil {
		t.Fatal("no error")
	}
	if s := log.String(); !strings.Contains(s, "SELECT absent FROM t") || !strings.Contains(s, "no such column") {
		t.Errorf("the log has %q", s)
	}
	log.Reset()
	slow := sqliteread.NewQuery("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 8000000) SELECT count(*) FROM n")
	if _, err := d.ReadAll(t.Context(), slow); err != nil {
		t.Fatal(err)
	}
	if s := log.String(); !strings.Contains(s, "RECURSIVE") {
		t.Errorf("a slow query isn't logged: %q", s)
	}
}

// TestReadAllAfterWrite: whoever was told that a write is committed reads it,
// with many writers, checkpoints, and readers that give up.
func TestReadAllAfterWrite(t *testing.T) {
	d, pool := openDB(t, filepath.Join(t.TempDir(), "a.db")+fileOptions+"&_synchronous=NORMAL", nil)
	createT(t, d)
	// A connection that opened the database when it was empty has to read before it
	// checkpoints with TRUNCATE. Else SQLite waits for a read lock of its own there.
	if _, err := pool.DB.ExecContext(t.Context(), "SELECT v FROM t"); err != nil {
		t.Fatal(err)
	}
	one := sqliteread.NewQuery("SELECT v FROM t WHERE k = ?")
	var wg sync.WaitGroup
	done := make(chan struct{})
	checks := make(chan struct{})
	go func() {
		defer close(checks)
		for {
			select {
			case <-done:
				return
			default:
				pool.ExecContext(context.Background(), "PRAGMA wal_checkpoint(TRUNCATE)")
			}
		}
	}()
	for w := range 24 {
		wg.Go(func() {
			for i := range 100 {
				k := 1000 + w
				err := d.Transaction(context.Background(), func(tx *DB) error {
					return tx.Exec(context.Background(), "INSERT INTO t VALUES (?, ?) ON CONFLICT DO UPDATE SET v = excluded.v", nil, k, i).Error
				})
				if err != nil {
					t.Error(err)
					return
				}
				if i%3 == 0 {
					ctx, cancel := context.WithCancel(context.Background())
					go cancel()
					if r, err := d.ReadAll(ctx, one, k); err == nil {
						r.Close()
					}
				}
				r, err := d.ReadAll(context.Background(), one, k)
				if err != nil {
					t.Error(err)
					return
				}
				if !r.Next() || r.Int() != int64(i) {
					t.Errorf("writer %d doesn't see its write %d", w, i)
				}
				r.Close()
			}
		})
	}
	wg.Wait()
	close(done)
	<-checks
}

// TestMapReads: ReadAll and ReadAhead read from the mapping, whether they had connections
// before or not, and whoever asked for it hears once of a page that can't be read.
func TestMapReads(t *testing.T) {
	for _, before := range []bool{false, true} {
		for _, ahead := range []bool{false, true} {
			path := filepath.Join(t.TempDir(), "x.db")
			d, pool := openDB(t, path+fileOptions, nil)
			createT(t, d)
			if err := d.Exec(t.Context(), "CREATE TABLE other (k)", nil).Error; err != nil {
				t.Fatal(err)
			}
			if before {
				readAllT(t, d)
			}
			var ended []error
			if err := pool.MapReads(t.Context(), func(err error) { ended = append(ended, err) }); errors.Is(err, syscall.ENOTSUP) {
				t.Skip(err)
			} else if err != nil {
				t.Fatal(err)
			}
			if err := d.Exec(t.Context(), "INSERT INTO t SELECT NULL, randomblob(500) FROM pragma_function_list LIMIT 100", nil).Error; err != nil {
				t.Fatal(err)
			}
			if err := d.Exec(t.Context(), "PRAGMA wal_checkpoint(TRUNCATE)", nil).Error; err != nil {
				t.Fatal(err)
			}
			if err := os.Truncate(path, 3*4096); err != nil { // both tables' roots are there, but none of the rows
				t.Fatal(err)
			}
			if err := d.Exec(t.Context(), "INSERT INTO other VALUES (1)", nil).Error; err != nil { // or SQLite has the pages
				t.Fatal(err)
			}
			read := d.ReadAll
			if ahead {
				read = d.ReadAhead
			}
			for range 2 {
				if _, err := read(t.Context(), readT, 1); err == nil {
					t.Errorf("before %v, ahead %v: no error", before, ahead)
				}
			}
			if len(ended) != 1 || ended[0] != sqliteread.ErrPage {
				t.Errorf("before %v, ahead %v: heard of %v", before, ahead, ended)
			}
		}
	}
}

func TestMapReadsInMemory(t *testing.T) {
	d, pool := openDB(t, "file::memory:?cache=shared", nil)
	createT(t, d)
	if err := pool.MapReads(t.Context(), nil); err != nil {
		t.Error(err)
	}
	if got := readAllT(t, d); got != wantT {
		t.Errorf("got %s", got)
	}
}

// TestMapReadsAgain: once the file is mapped, later calls have that mapping back if it was
// given up, and don't map the file again. After a page couldn't be read they never do.
func TestMapReadsAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.db")
	d, pool := openDB(t, path+fileOptions, nil)
	createT(t, d)
	calls := 0
	ended := func(error) { calls++ }
	if err := pool.MapReads(t.Context(), ended); errors.Is(err, syscall.ENOTSUP) {
		t.Skip(err)
	} else if err != nil {
		t.Fatal(err)
	}
	m := pool.mapping
	if err := pool.MapReads(t.Context(), nil); err != nil || pool.mapping != m {
		t.Errorf("the second call returned %v, and it's the same mapping: %v", err, pool.mapping == m)
	}
	if err := d.Exec(t.Context(), "PRAGMA wal_checkpoint(TRUNCATE)", nil).Error; err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, 4096); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ReadAll(t.Context(), readT, 1); err == nil {
		t.Error("no error")
	}
	if err := pool.MapReads(t.Context(), nil); err != sqliteread.ErrPage || calls != 1 {
		t.Errorf("after a failure it returned %v, and %d calls said that it's over", err, calls)
	}
}
