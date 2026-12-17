package server

import (
	"database/sql"
	"path/filepath"
	"sync"
	"testing"

	_ "github.com/mattn/go-sqlite3"
)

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
