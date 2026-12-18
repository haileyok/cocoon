package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/models"
)

// A start has to look at every account that an older version wrote to, and at
// none if there is no such account: with 100,000 accounts that took 10 seconds.
func TestStartLooksOnlyAtOlderWrites(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		exec := func(stmt string, args ...any) {
			t.Helper()
			if err := s.db.Exec(t.Context(), stmt, nil, args...).Error; err != nil {
				t.Fatal(err)
			}
		}
		listed := func() []string {
			t.Helper()
			var accounts []olderWrite
			if err := s.db.Raw(t.Context(), olderWritesQuery, nil, "").Scan(&accounts).Error; err != nil {
				t.Fatal(err)
			}
			dids := make([]string, len(accounts))
			for i, a := range accounts {
				dids[i] = a.Did
			}
			return dids
		}
		start := func() {
			t.Helper()
			for _, step := range []func() error{
				func() error { return s.indexOlderWrites(t.Context()) },
				func() error { return s.migrateSinceFloor(t.Context()) },
				func() error { return s.migratePublicBlobIndexes(t.Context()) },
			} {
				if err := step(); err != nil {
					t.Fatal(err)
				}
			}
			if left := listed(); len(left) != 0 {
				t.Fatalf("after a start %v are still to be looked at", left)
			}
		}
		write := func(did, rkey string) {
			t.Helper()
			mustApply(t, s, did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: &rkey, Record: rmPostRecord(rkey)})
		}

		// More accounts than one batch, all of them from before the column.
		for i := range 1100 {
			exec("INSERT INTO repos (did, email, rev) VALUES (?, ?, ?)", fmt.Sprintf("did:plc:old%d", i), fmt.Sprintf("old%d@test.invalid", i), "3222222222222")
		}
		exec("INSERT INTO repos (did, email) VALUES ('did:plc:norev', 'norev@test.invalid')")
		write(acct.Did, "a")
		exec("UPDATE repos SET written_rev = NULL")
		start()
		var indexed int64
		if err := s.db.Raw(t.Context(), "SELECT COUNT(*) FROM public_blob_indices WHERE complete", nil).Scan(&indexed).Error; err != nil || indexed < 1101 {
			t.Fatalf("%d blob indexes, %v", indexed, err)
		}

		write(acct.Did, "b")
		if got := listed(); len(got) != 0 {
			t.Fatalf("a write of this version counts as an older one's: %v", got)
		}

		// An older version moves the rev and knows nothing else.
		exec("UPDATE repos SET rev = '7zzzzzzzzzzzy' WHERE did = ?", acct.Did)
		exec("UPDATE blocks SET rev = '3222222222222' WHERE did = ?", acct.Did)
		if got := listed(); len(got) != 1 || got[0] != acct.Did {
			t.Fatalf("an older version wrote to %s, the start would look at %v", acct.Did, got)
		}
		start()
		var repo models.Repo
		if err := s.db.First(t.Context(), &repo, "did = ?", acct.Did).Error; err != nil || repo.SinceFloor != repo.Rev {
			t.Errorf("since_floor is %q at rev %q, %v", repo.SinceFloor, repo.Rev, err)
		}
		if index, rev := publicBlobIndexRev(t, s, acct.Did); index != rev {
			t.Errorf("the blob index is at %q, the repo at %q", index, rev)
		}

		if s.db.Client().Dialector.Name() != "sqlite" {
			return
		}
		for _, query := range []string{sinceFloorQuery, strings.Replace(olderWritesQuery, "?", "''", 1)} {
			if plan := sqliteQueryPlan(t, s, query); !strings.Contains(plan, "idx_repos_written_by_older") || strings.Contains(plan, "SCAN repos\n") {
				t.Errorf("a start reads every account: %s", plan)
			}
		}
	})
}

// Nor does it read every account to find rows that an older version stored in
// another form. On PostgreSQL this only runs the statements.
func TestStartReadsOnlyOutdatedAccounts(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		gdb := s.db.Client().WithContext(t.Context())
		for i, set := range []string{"email = 'Mixed@Case.test'", "deactivated = true, deactivated_at = NULL", "agent = false, email = 'x@" + agentEmailDomain + "'"} {
			old := s.createTestAccount(t, fmt.Sprintf("old%d.pds.test", i))
			if err := gdb.Exec("UPDATE repos SET "+set+" WHERE did = ?", old.Did).Error; err != nil {
				t.Fatal(err)
			}
		}
		for start, want := range []int64{3, 0} {
			var n int64
			if err := gdb.Raw("SELECT COUNT(*) FROM repos WHERE " + outdatedAccount).Scan(&n).Error; err != nil || n != want {
				t.Fatalf("before start %d there are %d outdated accounts, %v, want %d", start, n, err, want)
			}
			if err := s.Migrate(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		var fixed int64
		if err := gdb.Raw("SELECT COUNT(*) FROM repos WHERE email = 'mixed@case.test' OR deactivated_at IS NOT NULL OR agent").Scan(&fixed).Error; err != nil || fixed != 3 {
			t.Errorf("%d accounts were put right, %v", fixed, err)
		}
		if s.db.Client().Dialector.Name() != "sqlite" {
			return
		}
		for _, query := range []string{mixedCaseEmailsQuery, strings.Replace(dateDeactivationsQuery, "?", "''", 1), markAgentsQuery} {
			if plan := sqliteQueryPlan(t, s, query); !strings.Contains(plan, "idx_repos_outdated") {
				t.Errorf("a start reads every account: %s", plan)
			}
		}
	})
}

// A start passes new accounts by, though they have no blob index until they need
// one.
func TestNewAccountsAreNotOlderWrites(t *testing.T) {
	w := newSignupWorld(t, signupDBs(t, "sqlite")(), "new")
	defer w.stopRelay()
	if _, failure := w.signUp(t.Context(), nil); failure != "" {
		t.Fatal(failure)
	}
	if all, older := w.count("repos", "true"), w.count("repos", writtenByOlder); all == 0 || older != 0 {
		t.Errorf("%d of %d accounts count as written by an older version", older, all)
	}
}
