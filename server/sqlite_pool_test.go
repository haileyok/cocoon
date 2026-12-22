package server

import (
	"bytes"
	"database/sql"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	_ "github.com/mattn/go-sqlite3"
	"gorm.io/gorm"
)

// TestSQLiteWritesPagesTogether: the pages of a transaction don't take a system call each.
func TestSQLiteWritesPagesTogether(t *testing.T) {
	gdb, err := gorm.Open(SQLiteDialector(filepath.Join(t.TempDir(), "pages.db"), false), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"PRAGMA journal_mode=WAL", "CREATE TABLE t (v)"} {
		if err := gdb.Exec(q).Error; err != nil {
			t.Fatal(err)
		}
	}
	calls := func() (n int) {
		b, err := os.ReadFile("/proc/self/io")
		if err != nil {
			t.Skip(err)
		}
		_, after, _ := strings.Cut(string(b), "syscw: ")
		if _, err := fmt.Sscan(after, &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := calls()
	if err := gdb.Exec("INSERT INTO t VALUES (zeroblob(1000000))").Error; err != nil { // 245 pages
		t.Fatal(err)
	}
	if n := calls() - before; n > 60 {
		t.Errorf("%d calls for a megabyte", n)
	}
}

func TestLogWALWriter(t *testing.T) {
	for vfs, lines := range map[string]int{"": 1, "some": 0} {
		var out bytes.Buffer
		logWALWriter(slog.New(slog.NewTextHandler(&out, nil)), vfs)
		if got := out.String(); strings.Count(got, "\n") != lines || lines > 0 && !strings.Contains(got, "level=INFO") {
			t.Errorf("%q: logged %q", vfs, got)
		}
	}
}

// TestSQLitePoolReusesConnections runs bursts of concurrent queries and checks
// the pool keeps the connections between bursts instead of closing and
// reopening them.
func TestSQLitePoolReusesConnections(t *testing.T) {
	db, err := sql.Open(SQLiteDriverName, sqliteDSN(filepath.Join(t.TempDir(), "pool.db"), false))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	configureSQLitePool(db)

	const workers = 16
	burst := func() {
		var hold, wg sync.WaitGroup
		hold.Add(workers)
		for range workers {
			wg.Go(func() {
				conn, err := db.Conn(t.Context())
				if err != nil {
					t.Error(err)
					hold.Done()
					return
				}
				defer conn.Close()
				var n int
				if err := conn.QueryRowContext(t.Context(), "SELECT 1").Scan(&n); err != nil {
					t.Error(err)
				}
				// Hold the connection until every worker has one, so the
				// burst really needs workers connections at once.
				hold.Done()
				hold.Wait()
			})
		}
		wg.Wait()
	}
	for range 5 {
		burst()
	}

	st := db.Stats()
	if st.MaxIdleClosed != 0 {
		t.Errorf("pool closed %d connections it should have kept", st.MaxIdleClosed)
	}
	if st.OpenConnections != workers {
		t.Errorf("open connections = %d, want %d", st.OpenConnections, workers)
	}
}
