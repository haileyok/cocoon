package server

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/oauth/provider"
)

// countWhere counts rows of table matching cond.
func countWhere(t *testing.T, s *Server, table, cond string, args ...any) int64 {
	t.Helper()
	var n int64
	if err := s.db.Client().Table(table).Where(cond, args...).Count(&n).Error; err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return n
}

// TestDeleteAccountRemovesOauthGrants: deleteAccount must remove the
// account's OAuth tokens, their refresh-token replay history and its
// authorization requests. They are checked against session_version, which
// restarts at 0 if the DID is recreated, so leftovers would work again.
func TestDeleteAccountRemovesOauthGrants(t *testing.T) {
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	gone := s.createTestAccount(t, "gone.test")
	kept := s.createTestAccount(t, "kept.test")

	for _, a := range []*testAccount{gone, kept} {
		sub := a.Did
		tok := provider.OauthToken{Sub: a.Did, ClientId: "https://client.example", Token: "at-" + a.Did, RefreshToken: "rt-" + a.Did, ExpiresAt: time.Now().Add(time.Hour)}
		if err := s.db.Client().Create(&tok).Error; err != nil {
			t.Fatal(err)
		}
		if err := s.db.Client().Create(&provider.OauthUsedRefreshToken{TokenHash: "used-" + a.Did, OauthTokenID: tok.ID}).Error; err != nil {
			t.Fatal(err)
		}
		if err := s.db.Client().Create(&provider.OauthAuthorizationRequest{RequestId: "req-" + a.Did, Sub: &sub, ClientId: "https://client.example", ExpiresAt: time.Now().Add(time.Hour)}).Error; err != nil {
			t.Fatal(err)
		}
	}

	deleteTestAccount(t, s, gone, http.StatusOK)

	for _, c := range []struct {
		table, cond string
	}{
		{"oauth_tokens", "sub = ?"},
		{"oauth_authorization_requests", "sub = ?"},
		{"oauth_used_refresh_tokens", "token_hash = 'used-' || ?"},
	} {
		if n := countWhere(t, s, c.table, c.cond, gone.Did); n != 0 {
			t.Errorf("%s: %d rows of the deleted account remain", c.table, n)
		}
		if n := countWhere(t, s, c.table, c.cond, kept.Did); n != 1 {
			t.Errorf("%s: other account has %d rows, want 1", c.table, n)
		}
	}
}

// TestDeleteAccountPrunesEvents: after deleteAccount, replay from before the
// account's events carries only its #account deleted event, as in the
// reference's sequenceAccountDeletion, while other accounts' events stay.
func TestDeleteAccountPrunesEvents(t *testing.T) {
	ctx := context.Background()
	s, did := newApplyWritesServer(t)
	other := s.createTestAccount(t, "other.pds.test")
	s.seedGenesisRepo(t, other.Did, other.SigningKey)

	for i, d := range []string{did, other.Did} {
		urepo, err := s.getRepoActorByDid(ctx, d)
		if err != nil {
			t.Fatal(err)
		}
		rec := postRecord(fmt.Sprintf("secret %d", i))
		if _, err := s.repoman.applyWrites(ctx, urepo.Repo, []Op{{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Record: &rec}}, nil, nil); err != nil {
			t.Fatalf("applyWrites: %v", err)
		}
	}
	if types := eventTypesFor(t, s, did); !contains(types, "commit") {
		t.Fatalf("setup: no commit event for the account: %v", types)
	}

	deleteTestAccount(t, s, &testAccount{Did: did, Password: "correct-horse-battery-staple"}, http.StatusOK)

	var replayed []*firehose.Event
	if err := s.evtpersister.Playback(ctx, 0, func(e *firehose.Event) error {
		replayed = append(replayed, e)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var mine []string
	otherCommit := false
	for _, e := range replayed {
		typ, d, _, err := e.MarshalStored()
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case d == did && e.RepoAccount != nil && e.RepoAccount.Status.ValOr("") == "deleted":
			mine = append(mine, "account:deleted")
		case d == did:
			mine = append(mine, typ)
		case d == other.Did && e.RepoCommit != nil:
			otherCommit = true
		}
	}
	if len(mine) != 1 || mine[0] != "account:deleted" {
		t.Fatalf("replay for the deleted account = %v, want only its #account deleted event", mine)
	}
	if !otherCommit {
		t.Fatal("another account's commit was pruned")
	}
}
