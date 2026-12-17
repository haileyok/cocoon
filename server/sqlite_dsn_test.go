package server

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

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

// A time compares as the moment it is, whatever zone it was given in.
func TestSQLiteTimesCompareAcrossZones(t *testing.T) {
	gdb, err := gorm.Open(sqliteDialector(filepath.Join(t.TempDir(), "times.db"), false), &gorm.Config{})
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
