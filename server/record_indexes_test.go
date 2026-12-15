package server

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/models"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

// TestDropUnusedRecordIndexes builds records as older versions left it, with
// the three unused indexes, and checks the migration drops them and that the
// queries which could have used them still search the primary key instead of
// scanning the table.
func TestDropUnusedRecordIndexes(t *testing.T) {
	gdb, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "r.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := gdb.AutoMigrate(&models.Record{}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		"CREATE INDEX idx_records_created_at ON records(created_at)",
		"CREATE INDEX idx_record_did_created_at ON records(created_at desc)",
		"CREATE INDEX idx_record_did_nsid ON records(did, nsid)",
	} {
		if err := gdb.Exec(q).Error; err != nil {
			t.Fatal(err)
		}
	}

	if err := dropUnusedRecordIndexes(gdb); err != nil {
		t.Fatal(err)
	}
	// A second run finds nothing to drop.
	if err := dropUnusedRecordIndexes(gdb); err != nil {
		t.Fatal(err)
	}
	var left []string
	if err := gdb.Raw("SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'records' AND name NOT LIKE 'sqlite_autoindex%'").Scan(&left).Error; err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Fatalf("indexes left on records: %v", left)
	}

	for _, q := range []string{
		"SELECT DISTINCT(nsid) FROM records WHERE did = 'did:plc:x'",
		"SELECT * FROM records WHERE did = 'did:plc:x' AND nsid = 'app.bsky.feed.post' ORDER BY rkey DESC LIMIT 50",
		"SELECT value FROM records WHERE did = 'did:plc:x' AND nsid = 'app.bsky.feed.post' AND rkey = 'k'",
	} {
		var plan []struct{ Detail string }
		if err := gdb.Raw("EXPLAIN QUERY PLAN " + q).Scan(&plan).Error; err != nil {
			t.Fatal(err)
		}
		var details []string
		for _, p := range plan {
			details = append(details, p.Detail)
		}
		got := strings.Join(details, "; ")
		if !strings.Contains(got, "sqlite_autoindex_records_1") || strings.Contains(got, "SCAN records") {
			t.Errorf("%s\n  plan: %s", q, got)
		}
	}
}
