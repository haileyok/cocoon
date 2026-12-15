package server

import (
	"context"
	"path/filepath"
	"testing"

	"gorm.io/gorm"
)

// TestSqliteDSNSetsEveryConnection opens the database as server.New does
// and checks synchronous, busy_timeout and wal_autocheckpoint on several
// pooled connections held open at once, so each is a distinct SQLite
// connection.
func TestSqliteDSNSetsEveryConnection(t *testing.T) {
	for _, tc := range []struct {
		full bool
		want int // PRAGMA synchronous: 1 NORMAL, 2 FULL
	}{{false, 1}, {true, 2}} {
		gdb, err := gorm.Open(sqliteDialector(filepath.Join(t.TempDir(), "c.db"), tc.full), &gorm.Config{})
		if err != nil {
			t.Fatal(err)
		}
		sqlDB, err := gdb.DB()
		if err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		for i := range 4 {
			c, err := sqlDB.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			var sync, busy, ckpt int
			if err := c.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&sync); err != nil {
				t.Fatal(err)
			}
			if err := c.QueryRowContext(ctx, "PRAGMA wal_autocheckpoint").Scan(&ckpt); err != nil {
				t.Fatal(err)
			}
			if ckpt != sqliteWalAutocheckpoint {
				t.Fatalf("connection %d: wal_autocheckpoint=%d, want %d", i, ckpt, sqliteWalAutocheckpoint)
			}
			if err := c.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busy); err != nil {
				t.Fatal(err)
			}
			if sync != tc.want || busy != 10000 {
				t.Fatalf("full=%v connection %d: synchronous=%d busy_timeout=%d, want %d and 10000", tc.full, i, sync, busy, tc.want)
			}
		}
		_ = sqlDB.Close()
	}
}
