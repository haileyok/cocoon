package server

import (
	"slices"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/sqliteread"
)

// TestReadQueriesUseIndexes looks at how SQLite runs each query of db.ReadAll and the like:
// they answer most requests, and one that went through a table or sorted would
// cost more with every account on the server.
func TestReadQueriesUseIndexes(t *testing.T) {
	s := newTestServer(t)
	queries := sqliteread.Queries()
	if len(queries) < 10 {
		t.Fatalf("only %d queries", len(queries))
	}
	for _, q := range queries {
		if strings.HasPrefix(q.SQL(), "EXPLAIN") {
			continue // from an earlier run of this test
		}
		if strings.Contains(q.SQL(), `COLLATE "C"`) {
			continue // PostgreSQL's; see TestSpaceListsInByteOrderOnPostgres
		}
		var plan []struct{ Detail string }
		args := make([]any, strings.Count(q.SQL(), "?"))
		for i := range args {
			args[i] = "1"
		}
		// On the connections that run it: their plans don't depend on the arguments.
		rows, err := s.db.ReadAll(t.Context(), sqliteread.NewQuery("EXPLAIN QUERY PLAN "+q.SQL()), args...)
		if err != nil {
			t.Errorf("%s: %v", q.SQL(), err)
			continue
		}
		for rows.Next() {
			rows.Skip(3)
			plan = append(plan, struct{ Detail string }{rows.String()})
		}
		rows.Close()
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
// in spaces.
func TestUploadChecksDoNotGrow(t *testing.T) {
	s := newTestServer(t)
	var plan []struct{ Detail string }
	if err := s.db.Raw(t.Context(), "EXPLAIN QUERY PLAN "+uploadStateQuery.SQL(), nil, "1", "1", "1", "1", "1").Scan(&plan).Error; err != nil {
		t.Fatal(err)
	}
	for table, columns := range map[string]string{
		"r": "(did=?)", "takedowns": "(did=? AND subject=?)", "public_blob_indices": "(did=?)",
		"public_blob_refs": "(did=? AND blob_cid=?)", "space_record_blobs": "(did=? AND blob_cid=?)", "blobs": "(did=? AND cid=?)",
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

// A page of a space's operations begins at its cursor.
func TestSpaceOpsBeginAtTheCursor(t *testing.T) {
	s := newTestServer(t)
	for which, q := range spaceOpsQueries {
		if !which.after {
			continue
		}
		var plan []struct{ Detail string }
		if err := s.db.Raw(t.Context(), "EXPLAIN QUERY PLAN "+q.SQL(), nil, "1", "1", "1", 1, 1).Scan(&plan).Error; err != nil {
			t.Fatal(err)
		}
		if len(plan) == 0 || !strings.HasSuffix(plan[0].Detail, "(did=? AND space=? AND (rev,idx)>(?,?))") {
			t.Errorf("%+v: %v", which, plan)
		}
	}
}
