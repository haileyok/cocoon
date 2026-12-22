package server

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/haileyok/cocoon/internal/db"
)

// Two refreshes with the same token lead to the same next one, also in one group and if
// that is stored again because a commit fails. One that is refused has no part in it.
func TestSessionRefreshInCommitGroups(t *testing.T) {
	for _, failing := range []bool{false, true} {
		t.Run(fmt.Sprintf("a commit fails: %t", failing), func(t *testing.T) {
			const accounts = 14 // the last one's commit comes after the refreshes
			s := newTestServer(t)
			s.evtman = s.newTestEvtman(t)
			s.repoman = NewRepoMan(s)
			p := s.evtpersister
			_, missing := blobRecord(t, "not uploaded")
			var dids []string
			var fns []func()
			errs := make([]error, accounts)
			for i := range accounts {
				acct := s.createTestAccount(t, fmt.Sprintf("a%d.pds.test", i))
				s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
				dids = append(dids, acct.Did)
				repo, rec := mustRepoActor(t, s, acct.Did).Repo, rmPostRecord("x")
				if failing && i == accounts-1 {
					rec = &missing
				}
				fns = append(fns, func() {
					_, errs[i] = s.repoman.applyWrites(t.Context(), repo, []Op{{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Record: rec}}, nil, nil)
				})
			}
			claimsOf := func(token string) *sessionClaims {
				t.Helper()
				c, err := s.parseSessionToken(token)
				if err != nil {
					t.Fatal(err)
				}
				return c
			}
			one, other := claimsOf(mustCreateSession(t, s, dids[0]).RefreshToken), claimsOf(mustCreateSession(t, s, dids[0]).RefreshToken)
			unknown := *other
			unknown.TokenID = "unknown"
			got, refused := make([]*Session, 4), make([]error, 4)
			for i, c := range []*sessionClaims{one, &unknown, one, other} {
				fns = append(fns, func() { got[i], refused[i] = s.refreshSession(t.Context(), c) })
			}
			before, transactions := p.Seq, 0
			p.AfterPersist = func() { transactions++ }
			inOrder(t, s, fns...)

			stored := accounts
			if failing {
				stored--
			}
			for i, err := range errs {
				if (err != nil) != (i >= stored) {
					t.Errorf("commit %d: %v", i, err)
				}
			}
			if transactions != 1 || p.Seq != before+int64(stored) {
				t.Errorf("%d transactions, %d events, want 1 and %d", transactions, p.Seq-before, stored)
			}
			if !errors.Is(refused[1], errSessionEnded) || errors.Join(refused[0], refused[2], refused[3]) != nil {
				t.Fatalf("refreshes ended with %v", refused)
			}
			next := []*sessionClaims{claimsOf(got[0].RefreshToken), claimsOf(got[2].RefreshToken), claimsOf(got[3].RefreshToken)}
			if next[0].TokenID != next[1].TokenID || next[0].SessionID != one.SessionID || next[2].SessionID != other.SessionID {
				t.Errorf("the next tokens are %+v, %+v and %+v", *next[0], *next[1], *next[2])
			}
			if n := countRows(t, s, "SELECT COUNT(*) FROM session_refresh_tokens"); n != 4 {
				t.Errorf("%d tokens, want 4", n)
			}
			for i, c := range next {
				if _, err := s.refreshSession(t.Context(), c); err != nil {
					t.Errorf("next token %d: %v", i, err)
				}
			}
		})
	}
}

// A session can end between two attempts to store a group. Then a refresh that was in
// both isn't answered with the token of the first one.
func TestSessionRefreshOfSessionEndedBetweenAttempts(t *testing.T) {
	s := newTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")
	claims, err := s.parseSessionToken(mustCreateSession(t, s, acct.Did).RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	attempts := 0
	var ended, failed, refused error
	inOrder(t, s, func() {
		ended = s.evtpersister.storeShared(t.Context(), 1, func(ctx context.Context, tx *db.DB) error {
			if attempts++; attempts == 1 {
				return nil
			}
			return endOnlySession(ctx, tx, claims)
		})
	}, func() { _, refused = s.refreshSession(t.Context(), claims) }, func() {
		failed = s.evtpersister.storeShared(t.Context(), 1, func(context.Context, *db.DB) error { return errors.New("no room") })
	})
	if ended != nil || failed == nil || attempts != 2 {
		t.Fatalf("%d attempts, %v, %v", attempts, ended, failed)
	}
	if !errors.Is(refused, errSessionEnded) {
		t.Errorf("a refresh of a session that has ended: %v", refused)
	}
}

// Sign-outs stored with commits end as they do one by one, also if the group is stored
// again because a commit fails, and in either order with a refresh of the same session.
func TestSignOutInCommitGroups(t *testing.T) {
	limit := groupCommits
	t.Cleanup(func() { groupCommits = limit })
	run := func(t *testing.T, commits int, failing bool) (outcome string) {
		groupCommits = commits
		s := newTestServer(t)
		s.evtman = s.newTestEvtman(t)
		s.repoman = NewRepoMan(s)
		_, missing := blobRecord(t, "not uploaded")
		var fns []func()
		var did string
		errs := make([]error, 11)
		for i := range errs {
			acct := s.createTestAccount(t, fmt.Sprintf("a%d.pds.test", i))
			s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
			repo, rec := mustRepoActor(t, s, acct.Did).Repo, rmPostRecord("x")
			if did = acct.Did; failing && i == len(errs)-1 {
				rec = &missing
			}
			fns = append(fns, func() {
				_, errs[i] = s.repoman.applyWrites(t.Context(), repo, []Op{{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Record: rec}}, nil, nil)
			})
		}
		claims := make([]*sessionClaims, 4)
		for i := range claims {
			var err error
			if claims[i], err = s.parseSessionToken(mustCreateSession(t, s, did).RefreshToken); err != nil {
				t.Fatal(err)
			}
		}
		out, refreshed := make([]error, 4), make([]error, 2)
		var next *Session
		fns = append(fns,
			func() { out[0] = s.endSession(t.Context(), claims[0]) },
			func() { out[1] = s.endSession(t.Context(), claims[0]) }, // it's over already
			func() { next, refreshed[0] = s.refreshSession(t.Context(), claims[1]) },
			func() { out[2] = s.endSession(t.Context(), claims[1]) },
			func() { out[3] = s.endSession(t.Context(), claims[2]) },
			func() { _, refreshed[1] = s.refreshSession(t.Context(), claims[2]) },
		)
		transactions := 0
		s.evtpersister.AfterPersist = func() { transactions++ }
		inOrder(t, s, fns...)
		for i, err := range errs {
			if (err != nil) != (failing && i == len(errs)-1) {
				t.Errorf("commit %d: %v", i, err)
			}
		}
		if commits > 1 && transactions != 1 {
			t.Errorf("%d transactions with commits, so they weren't stored together", transactions)
		}
		outcome = fmt.Sprintf("signed out: %v, refreshed: %v\n", out, refreshed)
		if next != nil {
			c, err := s.parseSessionToken(next.RefreshToken)
			if err != nil {
				t.Fatal(err)
			}
			_, err = s.refreshSession(t.Context(), c)
			outcome += fmt.Sprintf("refreshed, then signed out, then refreshed: %v\n", err)
		}
		_, err := s.refreshSession(t.Context(), claims[3])
		return outcome + fmt.Sprintf("the other session: %v; %d sessions and %d tokens left", err,
			countRows(t, s, "SELECT COUNT(*) FROM sessions"), countRows(t, s, "SELECT COUNT(*) FROM session_refresh_tokens"))
	}
	want := fmt.Sprintf("signed out: [<nil> <nil> <nil> <nil>], refreshed: [<nil> %v]\nrefreshed, then signed out, then refreshed: %[1]v\nthe other session: <nil>; 1 sessions and 2 tokens left", errSessionEnded)
	for _, c := range []struct {
		commits int
		failing bool
	}{{1, false}, {64, false}, {64, true}} {
		if got := run(t, c.commits, c.failing); got != want {
			t.Errorf("up to %d together, with a commit that fails: %t:\n%s\nwant:\n%s", c.commits, c.failing, got, want)
		}
	}
}
