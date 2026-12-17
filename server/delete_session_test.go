package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

const deleteSessionPath = "/xrpc/com.atproto.server.deleteSession"

// An OAuth access token ends its own grant, and leaves the account's password
// sessions alone. TestSignOutEndsWholeSession has the other credentials.
func TestDeleteSessionRevokesOAuthGrant(t *testing.T) {
	s, session := setupRefreshTest(t)
	attachOauthProvider(t, s)
	r := httptest.NewRequest(http.MethodPost, deleteSessionPath, nil)
	setProxyTestOAuth(t, s, r, tokenClaims(t, session.AccessToken)["sub"].(string), "atproto transition:generic")
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("deleteSession with OAuth token: %d %s", w.Code, w.Body.String())
	}
	if n := countRows(t, s, "SELECT COUNT(*) FROM oauth_tokens WHERE token = ?", "proxy-test-access"); n != 0 {
		t.Fatal("OAuth token survived deleteSession")
	}
	expectLive(t, s, "password session", session)
}
