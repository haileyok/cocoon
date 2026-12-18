package server

import (
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/haileyok/cocoon/internal/sqliteread"
	"gorm.io/gorm"
)

// setCold makes every write one of an account that isn't in memory, or none.
func setCold(t *testing.T, cold bool) {
	was := threadDiskReads
	n := int64(0)
	threadDiskReads = func() int64 {
		if cold {
			n++
		}
		return n
	}
	t.Cleanup(func() { threadDiskReads = was })
}

// countPrefetches returns how many statements prefetch has run since the last call.
// They have to come before the commit is stored.
func countPrefetches(t *testing.T, s *Server) func() int {
	t.Helper()
	prefetches := map[string]bool{}
	for _, q := range slices.Concat([]*sqliteread.Query{prefetchAccountQuery, prefetchRecordQuery}, prefetchBlockQueries) {
		prefetches[q.SQL()] = true
	}
	var mu sync.Mutex
	n, storing := 0, false
	note := func(tx *gorm.DB) {
		mu.Lock()
		defer mu.Unlock()
		sql := tx.Statement.SQL.String()
		storing = storing || strings.HasPrefix(sql, "INSERT INTO blocks")
		if prefetches[sql] {
			n++
			if storing {
				t.Errorf("read only while the commit was stored: %s", sql)
			}
		}
	}
	cb := watched(s.db.Client()).Callback()
	if err := cb.Row().Before("gorm:row").Register("test:prefetch", note); err != nil {
		t.Fatal(err)
	}
	if err := cb.Raw().Before("gorm:raw").Register("test:prefetch", note); err != nil {
		t.Fatal(err)
	}
	return func() int {
		mu.Lock()
		defer mu.Unlock()
		was := n
		n, storing = 0, false
		return was
	}
}

// Only a write that had to read from the disk before the locks prefetches.
func TestPrefetchOnlyIfCold(t *testing.T) {
	s, _ := newCheckServer(t, newTestServer)
	did := newUncheckedRepo(t, s, "a", 300)
	count := countPrefetches(t, s)
	for _, tc := range []struct {
		cold bool
		ops  []Op
		want int
	}{
		{false, []Op{newPost("new1", "x")}, 0},
		{true, []Op{newPost("new2", "x")}, 3}, // the account, the record and the blocks to delete
		{true, []Op{dropPost("0001")}, 3},
		{true, []Op{dropPost("0002"), newPost("new3", "x")}, 4},
		{false, []Op{dropPost("0003")}, 0},
	} {
		setCold(t, tc.cold)
		mustApply(t, s, did, tc.ops...)
		if got := count(); got != tc.want {
			t.Errorf("a write of %d records prefetched %d times, want %d (cold: %v)", len(tc.ops), got, tc.want, tc.cold)
		}
		checkLinks(t, s, did)
	}
}

// A write doesn't need what it prefetches.
func TestPrefetchMayFail(t *testing.T) {
	setCold(t, true)
	s, log := newCheckServer(t, newTestServer)
	did := newUncheckedRepo(t, s, "a", 300)
	if err := s.db.Client().Exec("DROP INDEX idx_blocks_by_rev").Error; err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ReadAll(t.Context(), prefetchBlockQueries[0], did, []byte{1}); err == nil {
		t.Fatal("that read doesn't fail")
	}
	mustApply(t, s, did, newPost("new", "x"), dropPost("0001"))
	checkLinks(t, s, did)
	if errs := log.errors(5); errs != "" {
		t.Error(errs)
	}
}
