package server

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

const refreshSessionPath = "/xrpc/com.atproto.server.refreshSession"

func TestRefreshSessionRejectsOAuthGrant(t *testing.T) {
	s, session := setupRefreshTest(t)
	attachOauthProvider(t, s)
	proof := newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+refreshSessionPath, &session.AccessToken)
	parsed, _, err := new(jwt.Parser).ParseUnverified(proof, jwt.MapClaims{})
	if err != nil {
		t.Fatal(err)
	}
	keyJSON, err := json.Marshal(parsed.Header["jwk"])
	if err != nil {
		t.Fatal(err)
	}
	key, err := jwk.ParseKey(keyJSON)
	if err != nil {
		t.Fatal(err)
	}
	thumb, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	jkt := base64.RawURLEncoding.EncodeToString(thumb)
	// OAuth resource authentication uses the token row and matching DPoP key.
	grant := provider.OauthToken{
		Token: session.AccessToken, Sub: tokenClaims(t, session.AccessToken)["sub"].(string), ClientId: "http://localhost",
		RefreshToken: "oauth-refresh-test", ExpiresAt: time.Now().Add(time.Hour),
		Parameters: provider.ParRequest{Scope: "atproto", DpopJkt: &jkt},
	}
	if err := s.db.Create(context.Background(), &grant, nil).Error; err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, refreshSessionPath, nil)
	r.Header.Set("Authorization", "DPoP "+grant.Token)
	r.Header.Set("DPoP", proof)
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	if w.Code < 400 || w.Code >= 500 {
		t.Fatalf("expected OAuth rejection, got %d", w.Code)
	}
	if n := countRows(t, s, "SELECT COUNT(*) FROM session_refresh_tokens"); n != 1 {
		t.Fatalf("refresh tokens: %d", n)
	}
}

func refreshRequest(s *Server, authorization string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, refreshSessionPath, nil)
	r.Header.Set("Authorization", authorization)
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	return w
}

func setupRefreshTest(t *testing.T) (*Server, *Session) {
	t.Helper()
	s := newTestServer(t)
	account := s.createTestAccount(t, "refresh.pds.test")
	repo, err := s.getRepoActorByDid(context.Background(), account.Did)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.createSession(context.Background(), &repo.Repo)
	if err != nil {
		t.Fatal(err)
	}
	s.echo = echo.New()
	s.echo.Validator = newTestValidator()
	s.addRoutes()
	return s, session
}

func TestRefreshSessionRejectsOtherCredentials(t *testing.T) {
	s, session := setupRefreshTest(t)
	for _, auth := range []string{"", "Bearer " + session.AccessToken, "DPoP " + session.AccessToken} {
		// No OAuth provider is installed: refresh must reject DPoP before
		// entering OAuth authentication, irrespective of the token/proof.
		w := refreshRequest(s, auth)
		if w.Code < 400 || w.Code >= 500 {
			t.Fatalf("expected client error, got %d", w.Code)
		}
	}
	if w := refreshRequest(s, "Bearer "+session.RefreshToken); w.Code != 200 {
		t.Fatalf("valid refresh: %d %s", w.Code, w.Body.String())
	}
}

func TestRefreshSessionBearerSchemeCase(t *testing.T) {
	for _, scheme := range []string{"Bearer", "bearer", "BEARER"} {
		t.Run(scheme, func(t *testing.T) {
			s, session := setupRefreshTest(t)
			if w := refreshRequest(s, scheme+" "+session.RefreshToken); w.Code != http.StatusOK {
				t.Fatalf("valid refresh: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestRefreshSessionRejectsServiceAuth(t *testing.T) {
	s, _ := setupRefreshTest(t)
	var beforeSessions []models.Session
	var beforeRefresh []models.SessionRefreshToken
	if err := s.db.Client().Find(&beforeSessions).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Client().Find(&beforeRefresh).Error; err != nil {
		t.Fatal(err)
	}
	if len(beforeSessions) != 1 || len(beforeRefresh) != 1 {
		t.Fatal("expected one session with one refresh token")
	}
	repo, err := s.getRepoActorByDid(context.Background(), beforeSessions[0].Did)
	if err != nil {
		t.Fatal(err)
	}
	token := mintServiceAuthToken(t, repo.SigningKey, repo.Repo.Did, testDid,
		"com.atproto.server.refreshSession", time.Now().Add(time.Minute))
	if w := refreshRequest(s, "Bearer "+token); w.Code < 400 || w.Code >= 500 {
		t.Fatalf("expected service-auth rejection, got %d", w.Code)
	}
	var afterSessions []models.Session
	var afterRefresh []models.SessionRefreshToken
	if err := s.db.Client().Find(&afterSessions).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Client().Find(&afterRefresh).Error; err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(beforeSessions, afterSessions) || !reflect.DeepEqual(beforeRefresh, afterRefresh) {
		t.Fatal("service-auth rejection changed the sessions")
	}
}
