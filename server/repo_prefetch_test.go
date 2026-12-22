package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/sqliteread"
	"gorm.io/gorm"
)

// setCold makes every write one of an account that isn't in memory, or none.
func setCold(t *testing.T, cold bool) {
	was := threadDiskReads
	var n atomic.Int64
	threadDiskReads = func() int64 {
		if cold {
			n.Add(1)
		}
		return n.Load()
	}
	t.Cleanup(func() { threadDiskReads = was })
}

// onPrefetch calls note before every statement, with the account if prefetch runs it.
func onPrefetch(t *testing.T, s *Server, note func(sql, did string, prefetches bool)) {
	t.Helper()
	prefetches := map[string]bool{}
	for _, q := range slices.Concat([]*sqliteread.Query{prefetchAccountQuery, prefetchBlobsQuery, prefetchRecordQuery}, prefetchBlockQueries) {
		prefetches[q.SQL()] = true
	}
	before := func(tx *gorm.DB) {
		if sql := tx.Statement.SQL.String(); prefetches[sql] {
			note(sql, fmt.Sprint(tx.Statement.Vars[0]), true)
		} else {
			note(sql, "", false)
		}
	}
	cb := watched(s.db.Client()).Callback()
	if err := cb.Row().Before("gorm:row").Register("test:prefetch", before); err != nil {
		t.Fatal(err)
	}
	if err := cb.Raw().Before("gorm:raw").Register("test:prefetch", before); err != nil {
		t.Fatal(err)
	}
}

// countPrefetches returns how many statements prefetch has run since the last call.
// They have to come before the commit is stored.
func countPrefetches(t *testing.T, s *Server) func() int {
	t.Helper()
	var mu sync.Mutex
	n, storing := 0, false
	onPrefetch(t, s, func(sql, _ string, prefetches bool) {
		mu.Lock()
		defer mu.Unlock()
		storing = storing || strings.HasPrefix(sql, "INSERT INTO blocks")
		if prefetches {
			n++
			if storing {
				t.Errorf("read only while the commit was stored: %s", sql)
			}
		}
	})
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
		{true, []Op{dropPost("0001")}, 4},     // and its blobs
		{true, []Op{dropPost("0002"), newPost("new3", "x")}, 5},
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

func applyNew(ctx context.Context, s *Server, did string) error {
	repo, err := s.getRepoActorByDid(context.WithoutCancel(ctx), did)
	if err == nil {
		_, err = s.repoman.applyWrites(ctx, repo.Repo, []Op{newPost("new", "x")}, nil, nil)
	}
	return err
}

// One write at a time prefetches: on a slow disk the others' reads would delay those
// of the commit that is being stored, for which everybody waits.
func TestPrefetchOneAtATime(t *testing.T) {
	setCold(t, true)
	s, _ := newCheckServer(t, newTestServer)
	var dids []string
	for i := range 4 {
		dids = append(dids, newUncheckedRepo(t, s, fmt.Sprintf("a%d", i), 100))
	}
	var mu sync.Mutex
	var order []string
	onPrefetch(t, s, func(_, did string, prefetches bool) {
		if !prefetches {
			return
		}
		mu.Lock()
		first := !slices.Contains(order, did)
		order = append(order, did)
		mu.Unlock()
		if first { // leave the others time to start
			time.Sleep(50 * time.Millisecond)
		}
	})
	var wg sync.WaitGroup
	for _, did := range dids {
		wg.Go(func() {
			if err := applyNew(t.Context(), s, did); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if len(slices.Compact(slices.Clone(order))) != len(dids) {
		t.Errorf("writes prefetched at the same time: %v", order)
	}
}

// Whoever has gone doesn't wait for a turn to prefetch, with the account's lock.
func TestPrefetchTurnEndsWithTheRequest(t *testing.T) {
	setCold(t, true)
	s, _ := newCheckServer(t, newTestServer)
	did := newUncheckedRepo(t, s, "a", 100)
	s.repoman.prefetching <- struct{}{}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- applyNew(ctx, s, did) }()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("still waits")
	}
	<-s.repoman.prefetching
	mustApply(t, s, did, newPost("new", "x"))
	checkLinks(t, s, did)
}
