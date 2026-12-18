package server

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"gorm.io/gorm"
)

// TestSpaceListRecordsUsesIndex checks that SQLite pages listRecords off
// idx_space_record_uri instead of sorting every record a member has in the
// space, for each shape of the query.
func TestSpaceListRecordsUsesIndex(t *testing.T) {
	s := newTestServer(t)
	for which, q := range spaceRecordsQueries {
		if which.postgres {
			continue
		}
		args := make([]any, strings.Count(q.SQL(), "?"))
		for i := range args {
			args[i] = 1
		}
		var plan []struct{ Detail string }
		if err := s.db.Raw(t.Context(), "EXPLAIN QUERY PLAN "+q.SQL(), nil, args...).Scan(&plan).Error; err != nil {
			t.Fatal(err)
		}
		if p := fmt.Sprint(plan); !strings.Contains(p, "idx_space_record_uri") || strings.Contains(p, "TEMP B-TREE") {
			t.Errorf("%+v: plan %s, want idx_space_record_uri with no sort", which, p)
		} else if which.collection && !strings.Contains(p, "(did=? AND space=? AND uri>? AND uri<?)") {
			t.Errorf("%+v: plan %s goes through the other collections too", which, p)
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
	for _, sql := range reads {
		t.Errorf("reads values: %s", sql)
	}
	mu.Unlock()
	delete(params, "excludeValues")
	mustOK(t, alice.get("com.atproto.space.listRecords", params))
	mu.Lock()
	defer mu.Unlock()
	if len(reads) == 0 {
		t.Error("a read of values went unnoticed")
	}
}
