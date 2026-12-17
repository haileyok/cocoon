package server

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/db"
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
		ckpt int // with FULL nothing checkpoints between commits
	}{{false, 1, 100000}, {true, 2, 10000}} {
		gdb, err := gorm.Open(SQLiteDialector(filepath.Join(t.TempDir(), "c.db"), tc.full), &gorm.Config{})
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
			if ckpt != tc.ckpt {
				t.Fatalf("full=%v connection %d: wal_autocheckpoint=%d, want %d", tc.full, i, ckpt, tc.ckpt)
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

// The server's transactions read before they write, and rely on BEGIN having
// taken the write lock: see indexRecords.
func TestServerTransactionsHoldTheWriteLock(t *testing.T) {
	s := newServerFromArgs(t, "test-release")
	var path string
	if err := s.db.Raw(t.Context(), "SELECT file FROM pragma_database_list WHERE name = 'main'", nil).Scan(&path).Error; err != nil {
		t.Fatal(err)
	}
	other, err := sql.Open(SQLiteDriverName, path+"?_busy_timeout=0&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := s.db.Transaction(t.Context(), func(*db.DB) error {
		second, err := other.Begin()
		if err == nil {
			_ = second.Rollback()
			return errors.New("another writer started during the transaction")
		}
		if !strings.Contains(err.Error(), "database is locked") {
			return err
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	second, err := other.Begin()
	if err != nil {
		t.Fatalf("after the transaction: %v", err)
	}
	_ = second.Rollback()
}

// A time compares as the moment it is, whatever zone it was given in.
func TestSQLiteTimesCompareAcrossZones(t *testing.T) {
	gdb, err := gorm.Open(SQLiteDialector(filepath.Join(t.TempDir(), "times.db"), false), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	type row struct {
		ID        int
		CreatedAt time.Time // filled in by gorm, in the server's zone
		At        *time.Time
		Null      sql.NullTime
	}
	if err := gdb.AutoMigrate(&row{}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	at := now.In(time.FixedZone("west", -8*60*60))
	if err := gdb.Create(&row{ID: 1, At: &at, Null: sql.NullTime{Time: at, Valid: true}}).Error; err != nil {
		t.Fatal(err)
	}
	for _, zone := range []*time.Location{time.UTC, time.FixedZone("east", 14*60*60), time.FixedZone("west", -12*60*60)} {
		for _, column := range []string{"created_at", "at", "null"} {
			var n int64
			before, after := now.Add(-time.Minute).In(zone), now.Add(time.Minute).In(zone)
			if err := gdb.Raw(`SELECT COUNT(*) FROM rows WHERE "`+column+`" > ? AND "`+column+`" < ?`, before, after).Scan(&n).Error; err != nil {
				t.Fatal(err)
			}
			if n != 1 {
				t.Errorf("%s, stored now, isn't between a minute ago and in a minute, given in %v", column, zone)
			}
		}
	}
	var got row
	if err := gdb.First(&got, 1).Error; err != nil || got.At == nil || !got.At.Equal(at) {
		t.Errorf("read back %v (%v), want %v", got.At, err, at)
	}
}
