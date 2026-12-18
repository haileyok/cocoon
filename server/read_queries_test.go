package server

import (
	"slices"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/sqliteread"
)

// TestReadQueriesUseIndexes looks at how SQLite runs each query of db.ReadAll:
// they answer most requests, and one that went through a table or sorted would
// cost more with every account on the server.
func TestReadQueriesUseIndexes(t *testing.T) {
	s := newTestServer(t)
	queries := sqliteread.Queries()
	if len(queries) < 10 {
		t.Fatalf("only %d queries", len(queries))
	}
	for _, q := range queries {
		if strings.Contains(q.SQL(), `COLLATE "C"`) {
			continue // PostgreSQL's; see TestSpaceListsInByteOrderOnPostgres
		}
		var plan []struct{ Detail string }
		args := make([]any, strings.Count(q.SQL(), "?"))
		for i := range args {
			args[i] = "1"
		}
		if err := s.db.Raw(t.Context(), "EXPLAIN QUERY PLAN "+q.SQL(), nil, args...).Scan(&plan).Error; err != nil {
			t.Errorf("%s: %v", q.SQL(), err)
			continue
		}
		if len(plan) == 0 {
			t.Errorf("%s: no plan", q.SQL())
		}
		// The names of one account's collections, which it goes through and sorts.
		collections := q == collectionsQuery
		for _, step := range plan {
			table, scan := strings.CutPrefix(step.Detail, "SCAN ")
			switch {
			case scan && table == "CONSTANT ROW", collections && (table == "collection" || strings.Contains(step.Detail, "TEMP B-TREE")):
			case scan, strings.Contains(step.Detail, "TEMP B-TREE"), strings.Contains(step.Detail, "AUTOMATIC"):
				t.Errorf("%s:\n%v", q.SQL(), plan)
			}
		}
	}
}

// An upload's checks cost the same for an account with any number of blobs, also
// in spaces: SQLite would rather look for all of the account's there.
func TestUploadChecksDoNotGrow(t *testing.T) {
	s := newTestServer(t)
	var plan []struct{ Detail string }
	if err := s.db.Raw(t.Context(), "EXPLAIN QUERY PLAN "+uploadStateQuery.SQL(), nil, "1", "1", "1", "1", "1").Scan(&plan).Error; err != nil {
		t.Fatal(err)
	}
	for table, columns := range map[string]string{
		"r": "(did=?)", "takedowns": "(did=? AND subject=?)", "public_blob_indices": "(did=?)",
		"public_blob_refs": "(did=? AND blob_cid=?)", "space_record_blobs": "(blob_cid=?)", "blobs": "(did=? AND cid=?)",
	} {
		if !slices.ContainsFunc(plan, func(step struct{ Detail string }) bool {
			return strings.HasPrefix(step.Detail, "SEARCH "+table+" ") && strings.HasSuffix(step.Detail, columns)
		}) {
			t.Errorf("%s isn't searched by %s: %v", table, columns, plan)
		}
	}
	if strings.Contains(uploadStateQuery.SQL(), "COUNT") {
		t.Error("it counts")
	}
}
