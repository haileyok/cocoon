package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/provider"
)

const deleteSessionPath = "/xrpc/com.atproto.server.deleteSession"

func deleteSessionCount(t *testing.T, s *Server, model any, where string, arg string) int64 {
	t.Helper()
	var n int64
	if err := s.db.Client().Model(model).Where(where, arg).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

// deleteSession revokes the session behind whichever session credential it
// is given: a legacy refresh token (what official clients send), a legacy
// access token, or an OAuth access token.
func TestDeleteSessionRevokesSession(t *testing.T) {
	t.Run("legacy refresh token", func(t *testing.T) {
		s, session := setupRefreshTest(t)
		r := httptest.NewRequest(http.MethodPost, deleteSessionPath, nil)
		r.Header.Set("Authorization", "Bearer "+session.RefreshToken)
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("deleteSession with refresh token: %d %s", w.Code, w.Body.String())
		}
		if n := deleteSessionCount(t, s, &models.RefreshToken{}, "token = ?", session.RefreshToken); n != 0 {
			t.Fatal("refresh token survived deleteSession")
		}
		if n := deleteSessionCount(t, s, &models.Token{}, "refresh_token = ?", session.RefreshToken); n != 0 {
			t.Fatal("access token survived deleteSession")
		}
		if w := refreshRequest(s, "Bearer "+session.RefreshToken); w.Code == http.StatusOK {
			t.Fatal("refresh token still refreshes after deleteSession")
		}
	})

	t.Run("legacy access token", func(t *testing.T) {
		s, session := setupRefreshTest(t)
		r := httptest.NewRequest(http.MethodPost, deleteSessionPath, nil)
		r.Header.Set("Authorization", "Bearer "+session.AccessToken)
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("deleteSession with access token: %d %s", w.Code, w.Body.String())
		}
		if n := deleteSessionCount(t, s, &models.Token{}, "token = ?", session.AccessToken); n != 0 {
			t.Fatal("access token survived deleteSession")
		}
		if n := deleteSessionCount(t, s, &models.RefreshToken{}, "token = ?", session.RefreshToken); n != 0 {
			t.Fatal("refresh token survived deleteSession")
		}
	})

	t.Run("oauth access token", func(t *testing.T) {
		s, session := setupRefreshTest(t)
		attachOauthProvider(t, s)
		var legacy models.Token
		if err := s.db.Client().Where("token = ?", session.AccessToken).First(&legacy).Error; err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, deleteSessionPath, nil)
		setProxyTestOAuth(t, s, r, legacy.Did, "atproto transition:generic")
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("deleteSession with OAuth token: %d %s", w.Code, w.Body.String())
		}
		if n := deleteSessionCount(t, s, &provider.OauthToken{}, "token = ?", "proxy-test-access"); n != 0 {
			t.Fatal("OAuth token survived deleteSession")
		}
		// Revoking an OAuth token leaves the account's other sessions alone.
		if n := deleteSessionCount(t, s, &models.RefreshToken{}, "token = ?", session.RefreshToken); n != 1 {
			t.Fatal("deleteSession with an OAuth token revoked a legacy session")
		}
	})
}
