package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/provider"
	"gorm.io/gorm"
)

// postOauthToken drives /oauth/token through the full router with a fresh
// DPoP proof, the way a real client would.
func postOauthToken(t *testing.T, s *Server, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	proof := newTestDpopProof(t, s, "POST", "https://"+testHostname+"/oauth/token", nil)
	r := httptest.NewRequest("POST", "https://"+testHostname+"/oauth/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("DPoP", proof)
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	return w
}

// assertInvalidGrant checks the RFC 6749 §5.2 error shape. OAuth clients key
// "this grant is dead, re-authenticate" off error=invalid_grant; any other
// code (e.g. the XRPC-style "InvalidToken") leaves them retrying forever.
func assertInvalidGrant(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != 400 {
		t.Fatalf("status = %d, want 400 (body %s)", w.Code, w.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body %q: %v", w.Body.String(), err)
	}
	if body["error"] != "invalid_grant" {
		t.Fatalf("error = %q, want %q (body %s)", body["error"], "invalid_grant", w.Body.String())
	}
	if body["error_description"] == "" {
		t.Fatalf("missing error_description (body %s)", w.Body.String())
	}
}

func TestOauthTokenRefreshInvalidGrant(t *testing.T) {
	for _, tc := range []struct {
		name string
		// seed prepares the DB and returns the refresh token to present.
		seed func(t *testing.T, s *Server, account *testAccount) string
	}{
		{
			name: "unknown refresh token",
			seed: func(t *testing.T, s *Server, account *testAccount) string {
				return "never-issued"
			},
		},
		{
			name: "revoked by session version bump",
			seed: func(t *testing.T, s *Server, account *testAccount) string {
				seedRefreshToken(t, s, account.Did, "revoked-refresh")
				if err := s.db.Exec(context.Background(), "UPDATE repos SET session_version = session_version + 1 WHERE did = ?", nil, account.Did).Error; err != nil {
					t.Fatal(err)
				}
				return "revoked-refresh"
			},
		},
		{
			name: "account no longer exists",
			seed: func(t *testing.T, s *Server, account *testAccount) string {
				seedRefreshToken(t, s, "did:plc:doesnotexistxxxxxxxxxxxx", "orphan-refresh")
				return "orphan-refresh"
			},
		},
		{
			name: "session expired",
			seed: func(t *testing.T, s *Server, account *testAccount) string {
				seedRefreshToken(t, s, account.Did, "old-session-refresh")
				old := time.Now().Add(-15 * 24 * time.Hour)
				if err := s.db.Exec(context.Background(), "UPDATE oauth_tokens SET created_at = ? WHERE refresh_token = ?", nil, old, "old-session-refresh").Error; err != nil {
					t.Fatal(err)
				}
				return "old-session-refresh"
			},
		},
		{
			name: "refresh token expired",
			seed: func(t *testing.T, s *Server, account *testAccount) string {
				seedRefreshToken(t, s, account.Did, "stale-refresh")
				old := time.Now().Add(-15 * 24 * time.Hour)
				if err := s.db.Exec(context.Background(), "UPDATE oauth_tokens SET updated_at = ? WHERE refresh_token = ?", nil, old, "stale-refresh").Error; err != nil {
					t.Fatal(err)
				}
				return "stale-refresh"
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, account := endpointTestServer(t)
			refresh := tc.seed(t, s, account)
			w := postOauthToken(t, s, url.Values{
				"client_id":     {"http://localhost"},
				"grant_type":    {"refresh_token"},
				"refresh_token": {refresh},
			})
			assertInvalidGrant(t, w)
			if countOauthTokens(t, s) != 0 {
				t.Fatal("invalid refresh left its session usable")
			}
		})
	}
}

func TestOauthTokenRefreshRotation(t *testing.T) {
	for _, name := range []string{"sequential", "concurrent", "update failure", "history failure"} {
		t.Run(name, func(t *testing.T) {
			s, account := endpointTestServer(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			sqlDB, err := s.db.Client().DB()
			if err != nil {
				t.Fatal(err)
			}
			sqlDB.SetMaxOpenConns(1)
			auth, _ := authorizationCodeFixture(t, s, account)
			auth.Parameters.Scope = "atproto include:com.example.permissions"
			token := provider.OauthToken{
				ClientId: auth.ClientId, ClientAuth: auth.ClientAuth, Sub: account.Did,
				Parameters: auth.Parameters, Token: "old-access", RefreshToken: "old-refresh",
				ExpiresAt: time.Now().Add(time.Hour),
			}
			other := token
			other.Token, other.RefreshToken = "other-access", "other-refresh"
			for _, session := range []*provider.OauthToken{&token, &other} {
				if err := s.db.Create(ctx, session, nil).Error; err != nil {
					t.Fatal(err)
				}
			}
			if name == "sequential" {
				// Upgrade a database whose sessions predate replay history.
				if err := s.db.Exec(ctx, "DROP TABLE oauth_used_refresh_tokens", nil).Error; err != nil {
					t.Fatal(err)
				}
				for range 2 {
					if err := s.Migrate(context.Background()); err != nil {
						t.Fatal(err)
					}
				}
			}
			history := func() int64 {
				t.Helper()
				var n int64
				if err := s.db.Raw(ctx, "SELECT COUNT(*) FROM oauth_used_refresh_tokens", nil).Scan(&n).Error; err != nil {
					t.Fatal(err)
				}
				return n
			}
			prune := func() {
				t.Helper()
				if _, err := s.pruneOauthTokens(ctx, time.Now()); err != nil {
					t.Fatal(err)
				}
			}
			refresh := func(refreshToken string) *httptest.ResponseRecorder {
				t.Helper()
				form := url.Values{"client_id": {auth.ClientId}, "grant_type": {"refresh_token"}, "refresh_token": {refreshToken}}
				w := httptest.NewRecorder()
				s.echo.ServeHTTP(w, authorizationCodeRequest(t, s, form).WithContext(ctx))
				return w
			}
			n := 1
			if name == "concurrent" {
				n = 8
			}
			var arrived atomic.Int32
			release := make(chan struct{})
			s.scopeResolver = codeExchangeResolver(func(ctx context.Context) {
				if arrived.Add(1) == int32(n) {
					close(release)
				}
				select {
				case <-release:
				case <-ctx.Done():
				}
			})
			if name == "update failure" || name == "history failure" {
				target := "UPDATE ON oauth_tokens"
				if name == "history failure" {
					target = "INSERT ON oauth_used_refresh_tokens"
				}
				if err := s.db.Exec(ctx, "CREATE TRIGGER fail_rotation BEFORE "+target+" BEGIN SELECT RAISE(ABORT, 'test failure'); END", nil).Error; err != nil {
					t.Fatal(err)
				}
				if w := refresh(token.RefreshToken); w.Code != 500 {
					t.Fatalf("failed update: %d %s", w.Code, w.Body.String())
				}
				// Failed rotation rolls back history and revokes only this session.
				if countOauthTokens(t, s) != 1 || history() != 0 {
					t.Fatal("failed rotation left its session or partial history")
				}
				if err := s.db.First(ctx, &provider.OauthToken{}, "id = ? AND refresh_token = ?", other.ID, other.RefreshToken).Error; err != nil {
					t.Fatalf("failed rotation changed an unrelated session: %v", err)
				}
				if err := s.db.Exec(ctx, "DROP TRIGGER fail_rotation", nil).Error; err != nil {
					t.Fatal(err)
				}
				assertInvalidGrant(t, refresh(token.RefreshToken))
				return
			}
			results := make(chan *httptest.ResponseRecorder, n)
			for range n {
				r := authorizationCodeRequest(t, s, url.Values{
					"client_id": {auth.ClientId}, "grant_type": {"refresh_token"}, "refresh_token": {token.RefreshToken},
				}).WithContext(ctx)
				go func() {
					w := httptest.NewRecorder()
					s.echo.ServeHTTP(w, r)
					results <- w
				}()
			}
			var response OauthTokenResponse
			successes := 0
			for range n {
				w := <-results
				if w.Code == 200 {
					successes++
					if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
						t.Fatal(err)
					}
				} else {
					assertInvalidGrant(t, w)
				}
			}
			// A concurrent loser presents a token that is already superseded,
			// so it revokes the winner's session as a replay would.
			wantSessions := int64(2)
			if name == "concurrent" {
				wantSessions = 1
			}
			if successes != 1 || countOauthTokens(t, s) != wantSessions {
				t.Fatalf("got %d successful responses and %d sessions, want 1 and %d", successes, countOauthTokens(t, s), wantSessions)
			}
			const wantScope = "repo:com.example.record?action=create atproto"
			if response.TokenType != "DPoP" || response.Sub != account.Did || response.Scope != wantScope || response.RefreshToken == token.RefreshToken {
				t.Fatalf("incorrect rotated credentials: %+v", response)
			}
			parsed, err := jwt.Parse(response.AccessToken, func(*jwt.Token) (any, error) { return s.privateKey.Public(), nil }, jwt.WithValidMethods([]string{"ES256"}))
			if err != nil {
				t.Fatal(err)
			}
			claims := parsed.Claims.(jwt.MapClaims)
			cnf, ok := claims["cnf"].(map[string]any)
			if !ok || cnf["jkt"] != *auth.Parameters.DpopJkt {
				t.Fatal("DPoP confirmation differs from the refreshed grant")
			}
			if _, present := claims["scope"]; present {
				t.Fatal("JWT duplicates database-backed scopes")
			}
			if name != "concurrent" {
				var stored provider.OauthToken
				if err := s.db.First(ctx, &stored, "token = ?", response.AccessToken).Error; err != nil {
					t.Fatal(err)
				}
				if stored.ID != token.ID || stored.RefreshToken != response.RefreshToken || stored.Parameters.Scope != wantScope {
					t.Fatal("response differs from the stored refresh token or scopes")
				}
				// Keep rotating, so the replay below presents a token two
				// generations old rather than the immediate predecessor.
				for range 2 {
					w := refresh(response.RefreshToken)
					if w.Code != 200 {
						t.Fatalf("valid rotation: %d %s", w.Code, w.Body.String())
					}
					if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
						t.Fatal(err)
					}
				}
				// Pruning keeps history for live sessions.
				prune()
				if history() != 3 {
					t.Fatalf("history = %d, want 3 rotated tokens", history())
				}
				// History keeps only a digest, never the token itself.
				var digests int64
				if err := s.db.Raw(ctx, "SELECT COUNT(*) FROM oauth_used_refresh_tokens WHERE oauth_token_id = ? AND token_hash = ?", nil,
					token.ID, fmt.Sprintf("%x", sha256.Sum256([]byte(token.RefreshToken)))).Scan(&digests).Error; err != nil {
					t.Fatal(err)
				}
				if digests != 1 {
					t.Fatal("history does not hold the superseded token's SHA-256 digest")
				}
			}
			// The replaying caller disconnects as revocation starts.
			replayCtx, cancelReplay := context.WithCancel(ctx)
			defer cancelReplay()
			if err := watched(s.db.Client()).Callback().Raw().Before("gorm:raw").Register("cancel-replay", func(tx *gorm.DB) {
				if strings.HasPrefix(tx.Statement.SQL.String(), "DELETE FROM oauth_tokens") {
					cancelReplay()
				}
			}); err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			s.echo.ServeHTTP(w, authorizationCodeRequest(t, s, url.Values{
				"client_id": {auth.ClientId}, "grant_type": {"refresh_token"}, "refresh_token": {token.RefreshToken},
			}).WithContext(replayCtx))
			if err := watched(s.db.Client()).Callback().Raw().Remove("cancel-replay"); err != nil {
				t.Fatal(err)
			}
			assertInvalidGrant(t, w)
			if name != "concurrent" && replayCtx.Err() == nil {
				t.Fatal("replay was not canceled during revocation")
			}
			if countOauthTokens(t, s) != 1 {
				t.Fatal("refresh replay must revoke the matching session")
			}
			if err := s.db.First(ctx, &provider.OauthToken{}, "id = ? AND refresh_token = ?", other.ID, other.RefreshToken).Error; err != nil {
				t.Fatalf("replay changed an unrelated session: %v", err)
			}

			r := httptest.NewRequest("GET", "/xrpc/com.atproto.server.getSession", nil)
			r.Header.Set("Authorization", "DPoP "+response.AccessToken)
			r.Header.Set("DPoP", newTestDpopProofWithKey(t, s, r.Method, "https://"+testHostname+r.URL.String(), &response.AccessToken, s.privateKey))
			w = httptest.NewRecorder()
			s.echo.ServeHTTP(w, r)
			if w.Code != 401 {
				t.Fatalf("latest access token usable after replay: %d %s", w.Code, w.Body.String())
			}
			assertInvalidGrant(t, refresh(response.RefreshToken))
			prune()
			if history() != 0 {
				t.Fatal("revoked session left replay history after pruning")
			}

			// The unrelated session keeps working and gains its own history.
			if w := refresh(other.RefreshToken); w.Code != 200 {
				t.Fatalf("unrelated session refresh: %d %s", w.Code, w.Body.String())
			}
			prune()
			if countOauthTokens(t, s) != 1 || history() != 1 {
				t.Fatal("unrelated session or its history was not retained")
			}
		})
	}
}

func TestOauthRefreshRechecksAfterScopeResolution(t *testing.T) {
	for _, method := range []string{"none", "private_key_jwt"} {
		for _, change := range []string{"valid", "session expiry", "refresh expiry", "revocation", "token deletion", "account deletion"} {
			t.Run(method+"/"+change, func(t *testing.T) {
				s, account := endpointTestServer(t)
				ctx := t.Context()
				auth, _ := authorizationCodeFixture(t, s, account)
				auth.Parameters.Scope = "atproto include:com.example.permissions"
				form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"old-refresh"}}
				sessionLifetime, refreshLifetime := 14*24*time.Hour, 14*24*time.Hour
				if method == "private_key_jwt" {
					sessionLifetime, refreshLifetime = 730*24*time.Hour, 90*24*time.Hour
					auth.ClientAuth = confidentialClientFixture(t, s, form, []string{"authorization_code", "refresh_token"})
					auth.ClientId = form.Get("client_id")
				}
				form.Set("client_id", auth.ClientId)
				token := provider.OauthToken{
					ClientId: auth.ClientId, ClientAuth: auth.ClientAuth, Sub: account.Did,
					Parameters: auth.Parameters, Token: "old-access", RefreshToken: "old-refresh",
					ExpiresAt: time.Now().Add(-time.Hour), SessionVersion: 7,
				}
				// Valid refreshes may outlive access tokens and, for confidential clients, two weeks.
				token.CreatedAt = time.Now().Add(-sessionLifetime + 24*time.Hour)
				token.UpdatedAt = time.Now().Add(-refreshLifetime + 24*time.Hour)
				if err := s.db.Exec(ctx, "UPDATE repos SET session_version = ? WHERE did = ?", nil, token.SessionVersion, account.Did).Error; err != nil {
					t.Fatal(err)
				}
				if err := s.db.Create(ctx, &token, nil).Error; err != nil {
					t.Fatal(err)
				}
				// Compare against persisted precision (PostgreSQL stores microseconds).
				if err := s.db.First(ctx, &token, "id = ?", token.ID).Error; err != nil {
					t.Fatal(err)
				}
				resolved := false
				s.scopeResolver = codeExchangeResolver(func(ctx context.Context) {
					resolved = true
					var err error
					switch change {
					case "session expiry", "refresh expiry":
						expires := time.Now().Add(20 * time.Millisecond)
						column, lifetime := "created_at", sessionLifetime
						if change == "refresh expiry" {
							column, lifetime = "updated_at", refreshLifetime
						}
						err = s.db.Exec(ctx, "UPDATE oauth_tokens SET "+column+" = ? WHERE id = ?", nil, expires.Add(-lifetime), token.ID).Error
						time.Sleep(time.Until(expires) + time.Millisecond)
					case "revocation":
						err = s.db.Exec(ctx, "UPDATE repos SET session_version = session_version + 1 WHERE did = ?", nil, account.Did).Error
					case "token deletion":
						err = s.db.Exec(ctx, "DELETE FROM oauth_tokens WHERE id = ?", nil, token.ID).Error
					case "account deletion":
						err = s.db.Exec(ctx, "DELETE FROM repos WHERE did = ?", nil, account.Did).Error
					}
					if err != nil {
						t.Fatal(err)
					}
				})
				w := httptest.NewRecorder()
				s.echo.ServeHTTP(w, authorizationCodeRequest(t, s, form))
				if !resolved {
					t.Fatalf("request did not reach scope resolution: %d %s", w.Code, w.Body.String())
				}
				if change == "valid" {
					if w.Code != 200 {
						t.Fatalf("valid refresh rejected: %d %s", w.Code, w.Body.String())
					}
					var response OauthTokenResponse
					if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
						t.Fatal(err)
					}
					var stored provider.OauthToken
					if err := s.db.First(ctx, &stored, "token = ?", response.AccessToken).Error; err != nil {
						t.Fatal(err)
					}
					if stored.RefreshToken != response.RefreshToken || !stored.CreatedAt.Equal(token.CreatedAt) || !stored.UpdatedAt.After(token.UpdatedAt) {
						t.Fatal("rotation must preserve session creation time and renew refresh time")
					}
				} else {
					assertInvalidGrant(t, w)
					if countOauthTokens(t, s) != 0 {
						t.Fatal("rejected refresh must revoke its session")
					}
				}
			})
		}
	}
}

func TestOauthRefreshRejectionRevokesSession(t *testing.T) {
	for _, name := range []string{"wrong client", "wrong auth method", "wrong proof", "missing proof", "scope failure", "account lookup failure", "signing failure", "cancellation", "invalid proof", "invalid client", "unknown token", "revocation failure"} {
		t.Run(name, func(t *testing.T) {
			s, account := endpointTestServer(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			auth, _ := authorizationCodeFixture(t, s, account)
			token := provider.OauthToken{
				ClientId: auth.ClientId, ClientAuth: auth.ClientAuth, Parameters: auth.Parameters,
				Sub: account.Did, Token: "test-access", RefreshToken: "test-refresh", ExpiresAt: time.Now().Add(time.Hour),
			}
			switch name {
			case "wrong client", "revocation failure":
				token.ClientId = "http://localhost?scope=atproto"
			case "wrong auth method":
				token.ClientAuth.Method = "private_key_jwt"
			case "scope failure":
				token.Parameters.Scope = "atproto space:com.example.space"
				s.spaceTypes = declaredSpaceTypes{}
			case "account lookup failure":
				if err := s.db.Exec(ctx, "DROP TABLE actors", nil).Error; err != nil {
					t.Fatal(err)
				}
			case "cancellation":
				token.Parameters.Scope = "atproto include:com.example.permissions"
				s.scopeResolver = codeExchangeResolver(func(context.Context) { cancel() })
			}
			if err := s.db.Create(ctx, &token, nil).Error; err != nil {
				t.Fatal(err)
			}
			if name == "revocation failure" {
				if err := s.db.Exec(ctx, "CREATE TRIGGER fail_revoke BEFORE DELETE ON oauth_tokens BEGIN SELECT RAISE(ABORT, 'test failure'); END", nil).Error; err != nil {
					t.Fatal(err)
				}
			}
			seedRefreshToken(t, s, account.Did, "unrelated-session")
			form := url.Values{"client_id": {auth.ClientId}, "grant_type": {"refresh_token"}, "refresh_token": {token.RefreshToken}}
			if name == "unknown token" {
				form.Set("refresh_token", "not-issued")
			} else if name == "invalid client" {
				form.Set("client_id", "not-a-client")
			}
			r := authorizationCodeRequest(t, s, form).WithContext(ctx)
			switch name {
			case "wrong proof":
				r.Header.Set("DPoP", newTestDpopProof(t, s, r.Method, r.URL.String(), nil))
			case "missing proof":
				r.Header.Del("DPoP")
			case "invalid proof":
				r.Header.Set("DPoP", "not-a-proof")
			case "signing failure":
				// ES256 cannot sign with a P-384 key. Build the valid request first.
				key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				s.privateKey = key
			}
			w := httptest.NewRecorder()
			s.echo.ServeHTTP(w, r)
			wantStatus, wantCount, wantError := 400, int64(1), "invalid_grant"
			switch name {
			case "cancellation", "signing failure":
				wantStatus, wantError = 500, "server_error"
			case "account lookup failure":
				// An outage says nothing about the session, so it is kept, as
				// in the reference, which reads the account with the token.
				wantStatus, wantCount, wantError = 500, 2, "server_error"
			case "scope failure":
				// An unresolvable scope may be an outage: retryable, and
				// the session is kept (see TestRefreshResolutionFailureIsRetryable).
				wantStatus, wantCount, wantError = 500, 2, "server_error"
			case "invalid proof":
				wantStatus, wantCount, wantError = 401, 2, "invalid_dpop_proof"
			case "missing proof":
				// Refused before the refresh token is looked up, as in the
				// reference, so the session is kept.
				wantStatus, wantCount, wantError = 401, 2, "invalid_dpop_proof"
			case "invalid client":
				wantCount, wantError = 2, ""
			case "unknown token":
				wantCount = 2
			case "revocation failure":
				wantStatus, wantCount, wantError = 500, 2, "server_error"
			}
			if w.Code != wantStatus || countOauthTokens(t, s) != wantCount {
				t.Fatalf("status=%d sessions=%d, want %d/%d: %s", w.Code, countOauthTokens(t, s), wantStatus, wantCount, w.Body.String())
			}
			var body map[string]string
			if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body["error"] == "" || (wantError != "" && body["error"] != wantError) {
				t.Fatalf("expected %s: %s", wantError, w.Body.String())
			}
			if name == "revocation failure" {
				if err := s.db.Exec(ctx, "DROP TRIGGER fail_revoke", nil).Error; err != nil {
					t.Fatal(err)
				}
				w = httptest.NewRecorder()
				s.echo.ServeHTTP(w, authorizationCodeRequest(t, s, form))
				assertInvalidGrant(t, w)
				if countOauthTokens(t, s) != 1 {
					t.Fatal("retry did not revoke the rejected session")
				}
			}
			if err := s.db.First(t.Context(), &provider.OauthToken{}, "refresh_token = ?", "unrelated-session").Error; err != nil {
				t.Fatalf("rejection revoked unrelated session: %v", err)
			}
		})
	}
}

// A refresh without a DPoP proof is refused before the refresh token is
// looked up, as the reference's authenticateClient refuses it: the session
// and its refresh token survive, and a refresh with a proof then succeeds.
func TestOauthRefreshWithoutProofKeepsSession(t *testing.T) {
	s, account := endpointTestServer(t)
	auth, _ := authorizationCodeFixture(t, s, account)
	token := provider.OauthToken{
		ClientId: auth.ClientId, ClientAuth: auth.ClientAuth, Parameters: auth.Parameters,
		Sub: account.Did, Token: "test-access", RefreshToken: "test-refresh", ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := s.db.Create(t.Context(), &token, nil).Error; err != nil {
		t.Fatal(err)
	}
	form := url.Values{"client_id": {auth.ClientId}, "grant_type": {"refresh_token"}, "refresh_token": {token.RefreshToken}}
	r := authorizationCodeRequest(t, s, form)
	r.Header.Del("DPoP")
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	if w.Code != 401 || decodeOauthError(t, w) != "invalid_dpop_proof" {
		t.Fatalf("refresh without a proof: %d %s, want 401 invalid_dpop_proof", w.Code, w.Body.String())
	}
	if err := s.db.First(t.Context(), &provider.OauthToken{}, "refresh_token = ?", token.RefreshToken).Error; err != nil {
		t.Fatalf("a refresh without a proof revoked the session: %v", err)
	}
	w = httptest.NewRecorder()
	s.echo.ServeHTTP(w, authorizationCodeRequest(t, s, form))
	if w.Code != 200 {
		t.Fatalf("refresh with a proof: %d %s, want 200", w.Code, w.Body.String())
	}
}

// A refresh whose client goes away during the account lookup keeps its
// session: 499, then a retry succeeds.
func TestOauthRefreshAccountLookupDisconnectKeepsSession(t *testing.T) {
	s, account := endpointTestServer(t)
	auth, _ := authorizationCodeFixture(t, s, account)
	token := provider.OauthToken{
		ClientId: auth.ClientId, ClientAuth: auth.ClientAuth, Parameters: auth.Parameters,
		Sub: account.Did, Token: "test-access", RefreshToken: "test-refresh", ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := s.db.Create(t.Context(), &token, nil).Error; err != nil {
		t.Fatal(err)
	}
	reqCtx, disconnect := context.WithCancel(t.Context())
	defer disconnect()
	var reached atomic.Bool
	if err := watched(s.db.Client()).Callback().Row().Before("gorm:row").Register("disconnect-at-account-lookup", func(tx *gorm.DB) {
		if strings.HasPrefix(tx.Statement.SQL.String(), "SELECT "+accountColumns+" FROM repos r") && reached.CompareAndSwap(false, true) {
			disconnect()
		}
	}); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"client_id": {auth.ClientId}, "grant_type": {"refresh_token"}, "refresh_token": {token.RefreshToken}}
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, authorizationCodeRequest(t, s, form).WithContext(reqCtx))
	if !reached.Load() {
		t.Fatalf("the account lookup was never reached: %d %s", w.Code, w.Body.String())
	}
	if w.Code != 499 {
		t.Fatalf("refresh whose client went away: %d %s, want 499", w.Code, w.Body.String())
	}
	if err := s.db.First(t.Context(), &provider.OauthToken{}, "refresh_token = ?", token.RefreshToken).Error; err != nil {
		t.Fatalf("a disconnect at the account lookup revoked the session: %v", err)
	}
	w = httptest.NewRecorder()
	s.echo.ServeHTTP(w, authorizationCodeRequest(t, s, form))
	if w.Code != 200 {
		t.Fatalf("retry: %d %s, want 200", w.Code, w.Body.String())
	}
}

// A private_key_jwt client's refresh without a DPoP proof is refused before
// its assertion is recorded: the session is kept, and the same assertion with
// a proof then succeeds.
func TestOauthRefreshWithoutProofConfidentialClient(t *testing.T) {
	s, account := endpointTestServer(t)
	cc := newConfidentialClient(t)
	auth, _ := authorizationCodeFixture(t, s, account)
	auth.Parameters.RedirectURI = "https://example.com/callback"
	token := provider.OauthToken{
		ClientId: cc.id, ClientAuth: provider.ClientAuth{Method: "private_key_jwt", Kid: "client-key", Alg: "ES256", Jkt: cc.jkt},
		Parameters: auth.Parameters, Sub: account.Did, Token: "test-access", RefreshToken: "test-refresh", ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := s.db.Create(t.Context(), &token, nil).Error; err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"client_id": {cc.id}, "grant_type": {"refresh_token"}, "refresh_token": {token.RefreshToken},
		"client_assertion_type": {constants.ClientAssertionTypeJwtBearer}, "client_assertion": {cc.assertion(t, nil)},
	}
	r := authorizationCodeRequest(t, s, form)
	r.Header.Del("DPoP")
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	if w.Code != 401 || decodeOauthError(t, w) != "invalid_dpop_proof" {
		t.Fatalf("confidential refresh without a proof: %d %s, want 401 invalid_dpop_proof", w.Code, w.Body.String())
	}
	if err := s.db.First(t.Context(), &provider.OauthToken{}, "refresh_token = ?", token.RefreshToken).Error; err != nil {
		t.Fatalf("a refresh without a proof revoked the session: %v", err)
	}
	// The same assertion is accepted, so the refused request did not record it.
	w = httptest.NewRecorder()
	s.echo.ServeHTTP(w, authorizationCodeRequest(t, s, form))
	if w.Code != 200 {
		t.Fatalf("the same assertion with a proof: %d %s, want 200", w.Code, w.Body.String())
	}
}

func TestOauthRefreshLookupFailure(t *testing.T) {
	s, _ := endpointTestServer(t)
	if err := s.db.Exec(t.Context(), "DROP TABLE oauth_tokens", nil).Error; err != nil {
		t.Fatal(err)
	}
	w := postOauthToken(t, s, url.Values{"client_id": {"http://localhost"}, "grant_type": {"refresh_token"}, "refresh_token": {"unreadable"}})
	assertInvalidGrant(t, w)
}

func TestOauthTokenAuthorizationCodeInvalidGrant(t *testing.T) {
	const redirectURI = "http://127.0.0.1/"
	verifier := strings.Repeat("verifier", 8)
	hash := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(hash[:])

	for _, tc := range []struct {
		name string
		// seed prepares the DB and returns the authorization code to present.
		seed func(t *testing.T, s *Server, account *testAccount) string
	}{
		{
			name: "unknown or already-used code",
			seed: func(t *testing.T, s *Server, account *testAccount) string {
				return "never-issued-code"
			},
		},
		{
			name: "revoked by session version bump",
			seed: func(t *testing.T, s *Server, account *testAccount) string {
				ctx := context.Background()
				auth := provider.OauthAuthorizationRequest{
					RequestId:  "stale-auth",
					ClientId:   "http://localhost",
					ClientAuth: provider.ClientAuth{Method: "none"},
					Parameters: provider.ParRequest{
						Scope: "atproto", RedirectURI: redirectURI,
						CodeChallenge: &challenge, CodeChallengeMethod: "S256",
					},
					ExpiresAt: time.Now().Add(time.Hour),
					Sub:       to.StringPtr(account.Did),
					Code:      to.StringPtr("stale-code"),
				}
				if err := s.db.Create(ctx, &auth, nil).Error; err != nil {
					t.Fatal(err)
				}
				if err := s.db.Exec(ctx, "UPDATE repos SET session_version = session_version + 1 WHERE did = ?", nil, account.Did).Error; err != nil {
					t.Fatal(err)
				}
				return "stale-code"
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, account := endpointTestServer(t)
			code := tc.seed(t, s, account)
			w := postOauthToken(t, s, url.Values{
				"client_id":     {"http://localhost"},
				"grant_type":    {"authorization_code"},
				"code":          {code},
				"redirect_uri":  {redirectURI},
				"code_verifier": {verifier},
			})
			assertInvalidGrant(t, w)
		})
	}
}

// seedRefreshToken inserts an OAuth token for a public (auth method "none")
// client with no DPoP key binding, so the request reaches the grant checks.
func seedRefreshToken(t *testing.T, s *Server, sub, refresh string) {
	t.Helper()
	token := provider.OauthToken{
		ClientId:     "http://localhost",
		ClientAuth:   provider.ClientAuth{Method: "none"},
		Sub:          sub,
		Parameters:   provider.ParRequest{Scope: "atproto", RedirectURI: "http://127.0.0.1/"},
		Token:        "access-" + refresh,
		RefreshToken: refresh,
		ExpiresAt:    time.Now().Add(time.Hour),
	}
	if err := s.db.Create(context.Background(), &token, nil).Error; err != nil {
		t.Fatal(err)
	}
}
