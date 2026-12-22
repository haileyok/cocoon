package server

import (
	"bytes"
	"fmt"
	"log/slog"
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
		for _, query := range []string{strings.Replace(olderWritesQuery, "?", "''", 1), "SELECT COUNT(*) FROM repos WHERE " + writtenByOlder, strings.ReplaceAll(sinceFloorQuery, "?", "''")} {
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

// The first start of this version looks at every account, which can take many
// minutes on a slow disk. If it is stopped, the next one goes on from there.
func TestStoppedStartKeepsWhatItChecked(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		var logs bytes.Buffer
		s.logger = slog.New(slog.NewTextHandler(&logs, nil))
		exec := func(stmt string, args ...any) {
			t.Helper()
			if err := s.db.Exec(t.Context(), stmt, nil, args...).Error; err != nil {
				t.Fatal(err)
			}
		}
		count := func(where string) (n int64) {
			t.Helper()
			if err := s.db.Raw(t.Context(), "SELECT COUNT(*) FROM repos WHERE "+where, nil).Scan(&n).Error; err != nil {
				t.Fatal(err)
			}
			return n
		}
		const accounts, rev = 1200, "3222222222222"
		for i := range accounts {
			did := fmt.Sprintf("did:plc:0old%04d", i)
			exec("INSERT INTO repos (did, email, rev, root) VALUES (?, ?, ?, ?)", did, did+"@test.invalid", rev, []byte("root"))
			exec("INSERT INTO blocks (did, cid, rev, value) VALUES (?, ?, ?, ?)", did, []byte("root"), "3111111111111", []byte{0})
		}
		exec("UPDATE repos SET written_rev = rev WHERE did NOT LIKE 'did:plc:0old%'")
		// The start ends at this one, which is in the third batch.
		insertTestRecord(t, s, "did:plc:0old1100", "app.bsky.feed.post", "a", map[string]any{"$type": "app.bsky.feed.post"})
		exec("UPDATE records SET value = ? WHERE did = 'did:plc:0old1100'", []byte{0xff})

		if err := s.migratePublicBlobIndexes(t.Context()); err == nil {
			t.Fatal("a start accepted a malformed record")
		}
		if left := count(writtenByOlder); left != accounts-2*olderWritesBatch {
			t.Errorf("the next start looks at %d accounts, want the third batch of %d", left, accounts-2*olderWritesBatch)
		}
		if marked := count("since_floor = rev AND did LIKE 'did:plc:0old%'"); marked != accounts {
			t.Errorf("the floor of %d accounts is set, want %d", marked, accounts)
		}
		if got := logs.String(); !strings.Contains(got, "goes on where it was") || !strings.Contains(got, fmt.Sprintf("accounts=%d", accounts)) {
			t.Errorf("the log doesn't say what the start does: %s", got)
		}

		// An older version runs in between and writes to an account that was done.
		exec("UPDATE repos SET rev = '3333333333333' WHERE did = 'did:plc:0old0007'")
		exec("DELETE FROM records WHERE did = 'did:plc:0old1100'")
		logs.Reset()
		if err := s.migratePublicBlobIndexes(t.Context()); err != nil {
			t.Fatal(err)
		}
		if left := count(writtenByOlder); left != 0 {
			t.Errorf("%d accounts are left", left)
		}
		if n := count("since_floor = '3333333333333'"); n != 1 {
			t.Errorf("what the older version wrote in between wasn't looked at")
		}
		if logs.Len() > 0 && strings.Contains(logs.String(), "minutes") {
			t.Errorf("a short check is announced: %s", logs.String())
		}
	})
}
