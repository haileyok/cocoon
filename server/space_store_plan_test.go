package server

import (
	"errors"
	"strings"
	"sync"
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
	if err := watched(gdb).Callback().Query().After("gorm:query").Register("test:capture", func(db *gorm.DB) {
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
		if _, err := st.listRecords("at:space/a/b/c", 50, tc.cursor, tc.collection, false); err != nil {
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

// A record can be a megabyte, so its value is only read to be used.
func TestSpaceReadsSkipUnusedValues(t *testing.T) {
	p := newSpaceNet(t).newPDS()
	var mu sync.Mutex
	var reads []string
	capture := func(db *gorm.DB) {
		sql := db.Statement.SQL.String()
		if strings.Contains(sql, "space_records") && (strings.HasPrefix(sql, "SELECT *") || strings.Contains(sql, "value")) {
			mu.Lock()
			defer mu.Unlock()
			reads = append(reads, sql)
		}
	}
	cb := watched(p.s.db.Client()).Callback()
	if err := errors.Join(cb.Query().After("gorm:query").Register("test:capture", capture), cb.Row().After("gorm:row").Register("test:capture", capture)); err != nil {
		t.Fatal(err)
	}
	alice := p.createActor("alice")
	sp := createSpace(t, alice, spaceOpts{})
	params := map[string]string{"space": sp, "repo": alice.did, "excludeValues": "true"}
	r := mustOK(t, doWrite(alice, sp, writeOpts{rkey: "one"}))
	mustOK(t, doPut(alice, sp, writeOpts{rkey: "one", text: "new"}))
	if got := mustOK(t, alice.get("com.atproto.space.listRecords", params)).list("records"); len(got) != 1 || got[0]["value"] != nil || got[0]["cid"] == r.str("cid") {
		t.Errorf("listRecords: %v", got)
	}
	if got := mustOK(t, alice.get("com.atproto.space.listRepoOps", params)).list("ops"); len(got) != 2 || got[0]["value"] != nil || got[1]["value"] != nil {
		t.Errorf("listRepoOps: %v", got)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, sql := range reads {
		t.Errorf("reads values: %s", sql)
	}
}
