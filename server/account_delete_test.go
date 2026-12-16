package server

import (
	"net/http"
	"testing"
	"time"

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
