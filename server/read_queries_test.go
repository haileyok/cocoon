package server

import (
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
		for _, step := range plan {
			table, scan := strings.CutPrefix(step.Detail, "SCAN ")
			if scan && table != "collection" && table != "CONSTANT ROW" || strings.Contains(step.Detail, "TEMP B-TREE") || strings.Contains(step.Detail, "AUTOMATIC") {
				t.Errorf("%s:\n%v", q.SQL(), plan)
			}
		}
	}
}
