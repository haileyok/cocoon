package server

import (
	"path/filepath"
	"testing"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// TestSqliteStmtCacheSafe checks the per-connection statement cache that
// sqliteDSN turns on: a transaction that reads with cached statements still
// commits, and a cached SELECT * sees a column added by a later migration.
func TestSqliteStmtCacheSafe(t *testing.T) {
	type thing struct {
		ID   int `gorm:"primaryKey"`
		Name string
	}
	type thingV2 struct {
		ID    int `gorm:"primaryKey"`
		Name  string
		Extra string
	}

	gdb, err := gorm.Open(sqlite.Open(sqliteDSN(filepath.Join(t.TempDir(), "s.db"), false)), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sqlDB.Close() })
	// One connection, so every query below shares one statement cache.
	sqlDB.SetMaxOpenConns(1)

	if err := gdb.Table("things").AutoMigrate(&thing{}); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if err := gdb.Transaction(func(tx *gorm.DB) error {
			var got []thing
			if err := tx.Table("things").Find(&got).Error; err != nil {
				return err
			}
			if len(got) != i {
				t.Fatalf("round %d: %d rows before insert", i, len(got))
			}
			return tx.Table("things").Create(&thing{ID: i + 1, Name: "x"}).Error
		}); err != nil {
			t.Fatalf("round %d: %v", i, err)
		}
	}

	var before []thingV2
	if err := gdb.Raw("SELECT * FROM things").Scan(&before).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Table("things").AutoMigrate(&thingV2{}); err != nil {
		t.Fatal(err)
	}
	if err := gdb.Exec("UPDATE things SET extra = 'new'").Error; err != nil {
		t.Fatal(err)
	}
	var got []thingV2
	if err := gdb.Raw("SELECT * FROM things").Scan(&got).Error; err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Extra != "new" {
		t.Fatalf("after migration: %+v", got)
	}
}
