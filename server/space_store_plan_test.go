package server

import (
	"strings"
	"testing"

	"gorm.io/gorm"
)

// TestSpaceListRecordsUsesIndex checks that SQLite pages listRecords off
// idx_space_record_uri instead of sorting every record a member has in the
// space, for each shape of the query listRecords builds.
func TestSpaceListRecordsUsesIndex(t *testing.T) {
	s := newSubscribeTestServer(t)
	gdb := s.db.Client()
	// Capture the statement listRecords itself runs.
	var sqlText string
	var vars []any
	if err := gdb.Callback().Query().After("gorm:query").Register("test:capture", func(db *gorm.DB) {
		if db.Statement.Table == "space_records" {
			sqlText, vars = db.Statement.SQL.String(), db.Statement.Vars
		}
	}); err != nil {
		t.Fatal(err)
	}
	st := s.spaceStore(gdb, "did:plc:member")
	for _, tc := range []struct{ collection, cursor string }{
		{"", ""},
		{"", "at:space/x/y"},
		{"com.example.record", ""},
		{"com.example.record", "at:space/x/y"},
	} {
		sqlText = ""
		if _, err := st.listRecords("at:space/a/b/c", 50, tc.cursor, tc.collection); err != nil {
			t.Fatal(err)
		}
		if sqlText == "" {
			t.Fatal("listRecords ran no space_records query")
		}
		rows, err := gdb.Raw("EXPLAIN QUERY PLAN "+sqlText, vars...).Rows()
		if err != nil {
			t.Fatal(err)
		}
		var plan []string
		for rows.Next() {
			var id, parent, notused int
			var detail string
			if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, detail)
		}
		rows.Close()
		p := strings.Join(plan, "; ")
		if !strings.Contains(p, "idx_space_record_uri") || strings.Contains(p, "TEMP B-TREE") {
			t.Errorf("collection=%q cursor=%q: plan %q, want idx_space_record_uri with no sort", tc.collection, tc.cursor, p)
		}
	}
}
