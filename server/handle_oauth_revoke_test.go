package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

// newTestDpopProof builds a signed DPoP proof JWT acceptable to the server's
// DpopManager: a fresh ES256 key, the public JWK in the header, and a nonce
// drawn from the provider. When accessToken is non-nil, the `ath` claim binds
// the proof to that token (required when validating a resource request).
func newTestDpopProof(t *testing.T, s *Server, method, htu string, accessToken *string) string {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate dpop key: %v", err)
	}
	return newTestDpopProofWithKey(t, s, method, htu, accessToken, priv)
}

func newTestDpopProofWithKey(t *testing.T, s *Server, method, htu string, accessToken *string, priv *ecdsa.PrivateKey, edit ...func(jwt.MapClaims)) string {
	t.Helper()
	return newEditedDpopProof(t, s, method, htu, accessToken, priv, func(_, claims map[string]any) {
		for _, f := range edit {
			f(claims)
		}
	})
}

// newEditedDpopProof is newTestDpopProofWithKey with the JWT's header and
// claims adjusted by edit before signing.
func newEditedDpopProof(t *testing.T, s *Server, method, htu string, accessToken *string, priv *ecdsa.PrivateKey, edit func(header, claims map[string]any)) string {
	t.Helper()
	pub, err := jwk.FromRaw(priv.Public())
	if err != nil {
		t.Fatalf("build public jwk: %v", err)
	}
	pubBytes, err := json.Marshal(pub)
	if err != nil {
		t.Fatalf("marshal public jwk: %v", err)
	}
	var jwkMap map[string]any
	if err := json.Unmarshal(pubBytes, &jwkMap); err != nil {
		t.Fatalf("unmarshal public jwk: %v", err)
	}

	claims := jwt.MapClaims{
		"iat":   time.Now().Unix(),
		"jti":   helpers.RandomVarchar(20),
		"htm":   method,
		"htu":   htu,
		"nonce": s.oauthProvider.NextNonce(),
	}
	if accessToken != nil {
		hash := sha256.Sum256([]byte(*accessToken))
		claims["ath"] = base64.RawURLEncoding.EncodeToString(hash[:])
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["typ"] = "dpop+jwt"
	token.Header["jwk"] = jwkMap
	if edit != nil {
		edit(token.Header, claims)
	}

	signed, err := token.SignedString(priv)
	if err != nil {
		t.Fatalf("sign dpop proof: %v", err)
	}
	return signed
}

func countOauthTokens(t *testing.T, s *Server) int64 {
	t.Helper()
	var n int64
	if err := s.db.Raw(context.Background(), "SELECT COUNT(*) FROM oauth_tokens", nil).Scan(&n).Error; err != nil {
		t.Fatalf("count oauth tokens: %v", err)
	}
	return n
}

func seedOauthToken(t *testing.T, s *Server, clientID, accessToken, refreshToken string) {
	t.Helper()
	tok := &provider.OauthToken{
		ClientId: clientID,
		Sub:      "did:plc:revoketestsubjectxxxxxxx",
		Parameters: provider.ParRequest{
			AuthenticateClientRequestBase: provider.AuthenticateClientRequestBase{ClientID: clientID},
			Scope:                         "atproto",
		},
		ExpiresAt:    time.Now().Add(time.Hour),
		Token:        accessToken,
		RefreshToken: refreshToken,
	}
	if err := s.db.Create(context.Background(), tok, nil).Error; err != nil {
		t.Fatalf("seed oauth token: %v", err)
	}
}

func revokeForm(clientID, token string) string {
	form := url.Values{
		"client_id": {clientID},
		"token":     {token},
	}
	return form.Encode()
}

// TestHandleOauthRevokeDeletesToken verifies a known token is removed and the
// endpoint responds 200.
func TestHandleOauthRevokeDeletesToken(t *testing.T) {
	s := newTestServer(t)
	attachOauthProvider(t, s)

	seedOauthToken(t, s, "http://localhost", "access-abc", "refresh-abc")

	c, rec := newRequestContext(http.MethodPost, "/oauth/revoke", revokeForm("http://localhost", "access-abc"), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if err := s.handleOauthRevoke(c); err != nil {
		c.Error(err)
	}

	if rec.Code != 200 {
		t.Fatalf("expected 200, got %d (body %s)", rec.Code, rec.Body.String())
	}
	if n := countOauthTokens(t, s); n != 0 {
		t.Fatalf("expected token row deleted, got %d rows", n)
	}
}

// TestHandleOauthRevokeByRefreshToken verifies the token_type_hint-agnostic
// match: revoking by the refresh token also clears the row.
func TestHandleOauthRevokeByRefreshToken(t *testing.T) {
	s := newTestServer(t)
	attachOauthProvider(t, s)

	seedOauthToken(t, s, "http://localhost", "access-abc", "refresh-abc")

	c, rec := newRequestContext(http.MethodPost, "/oauth/revoke", revokeForm("http://localhost", "refresh-abc"), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if err := s.handleOauthRevoke(c); err != nil {
		c.Error(err)
	}

	if rec.Code != 200 {
		t.Fatalf("expected 200, got %d (body %s)", rec.Code, rec.Body.String())
	}
	if n := countOauthTokens(t, s); n != 0 {
		t.Fatalf("expected token row deleted, got %d rows", n)
	}
}

// TestHandleOauthRevokeUnknownToken verifies revocation of an unknown token is a
// 200 no-op (RFC 7009 §2.2).
func TestHandleOauthRevokeUnknownToken(t *testing.T) {
	s := newTestServer(t)
	attachOauthProvider(t, s)

	c, rec := newRequestContext(http.MethodPost, "/oauth/revoke", revokeForm("http://localhost", "does-not-exist"), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if err := s.handleOauthRevoke(c); err != nil {
		c.Error(err)
	}

	if rec.Code != 200 {
		t.Fatalf("expected 200 for unknown token, got %d (body %s)", rec.Code, rec.Body.String())
	}
}

// TestHandleOauthRevokeScopedToClient verifies a token issued to another client
// is not revoked: deletion is scoped by client_id.
func TestHandleOauthRevokeScopedToClient(t *testing.T) {
	s := newTestServer(t)
	attachOauthProvider(t, s)

	seedOauthToken(t, s, "http://localhost", "access-abc", "refresh-abc")

	// "http://localhost/" is a distinct (but still valid) localhost client_id.
	c, rec := newRequestContext(http.MethodPost, "/oauth/revoke", revokeForm("http://localhost/", "access-abc"), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	})
	if err := s.handleOauthRevoke(c); err != nil {
		c.Error(err)
	}

	if rec.Code != 200 {
		t.Fatalf("expected 200, got %d (body %s)", rec.Code, rec.Body.String())
	}
	if n := countOauthTokens(t, s); n != 1 {
		t.Fatalf("expected token to survive cross-client revoke, got %d rows", n)
	}
}

// TestOauthSessionMiddlewareUnknownTokenReturns401 verifies that a DPoP access
// token with no backing oauth_tokens row (e.g. after revocation) is rejected
// with 401 invalid_token and does not call next.
func TestOauthSessionMiddlewareUnknownTokenReturns401(t *testing.T) {
	s := newTestServer(t)
	attachOauthProvider(t, s)

	accessToken := "revoked-access-token"
	proof := newTestDpopProof(t, s, http.MethodGet, "https://"+testHostname+"/xrpc/com.atproto.server.getSession", &accessToken)

	c, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.server.getSession", "", map[string]string{
		"Authorization": "DPoP " + accessToken,
		"DPoP":          proof,
	})

	called := false
	next := func(e echo.Context) error {
		called = true
		return nil
	}

	if err := s.handleOauthSessionMiddleware(next)(c); err != nil {
		c.Error(err)
	}

	if called {
		t.Fatal("next should not be called for an unknown token")
	}
	if rec.Code != 401 {
		t.Fatalf("expected 401, got %d (body %s)", rec.Code, rec.Body.String())
	}

	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode body: %v", err)
	}
	if body["error"] != "invalid_token" {
		t.Fatalf("expected error invalid_token, got %q", body["error"])
	}
}

// postRevoke sends a revocation request through the router.
func postRevoke(t *testing.T, s *Server, form url.Values, proof string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if proof != "" {
		r.Header.Set("DPoP", proof)
	}
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	return w
}

// The answer to a client's last refresh can be lost, so what it holds at
// sign-out is a refresh token that was rotated, or it has only the code.
func TestRevokeByRotatedTokenAndCode(t *testing.T) {
	for _, which := range []string{"rotated refresh token", "code"} {
		t.Run(which, func(t *testing.T) {
			s, account := endpointTestServer(t)
			exchange := seedExchangeCodes(t, s, account, nil, "code-1")
			exchanged := tokenRequest(t, s, exchange("code-1", ""), "")
			var first OauthTokenResponse
			if err := json.Unmarshal(exchanged.Body.Bytes(), &first); err != nil || exchanged.Code != 200 {
				t.Fatalf("exchange: %d %s", exchanged.Code, exchanged.Body.String())
			}
			refresh := url.Values{"client_id": {"http://localhost"}, "grant_type": {"refresh_token"}, "refresh_token": {first.RefreshToken}}
			if w := tokenRequest(t, s, refresh, ""); w.Code != 200 {
				t.Fatalf("refresh: %d %s", w.Code, w.Body.String())
			}
			token := first.RefreshToken
			if which == "code" {
				token = "code-1"
			}
			w := postRevoke(t, s, url.Values{"client_id": {"http://localhost"}, "token": {token}}, "")
			if w.Code != 200 || strings.TrimSpace(w.Body.String()) != "{}" {
				t.Errorf("revoke: %d %q, want 200 {}", w.Code, w.Body.String())
			}
			if n := countOauthTokens(t, s); n != 0 {
				t.Errorf("%d sessions left", n)
			}
		})
	}
}

// Only the client a session belongs to can end it. A confidential client has
// to authenticate, with the key the session is bound to.
func TestRevokeChecksSessionOwner(t *testing.T) {
	s, _ := endpointTestServer(t)
	cc := newConfidentialClient(t)
	dpopKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	proofBy := func(key *ecdsa.PrivateKey) string {
		return newTestDpopProofWithKey(t, s, http.MethodPost, "https://"+testHostname+"/oauth/revoke", nil, key)
	}
	proof, err := s.oauthProvider.DpopManager.CheckProof(http.MethodPost, "https://"+testHostname+"/oauth/revoke", http.Header{"Dpop": {proofBy(dpopKey)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	session := func(clientID string, auth provider.ClientAuth) {
		t.Helper()
		if err := s.db.Exec(t.Context(), "DELETE FROM oauth_tokens", nil).Error; err != nil {
			t.Fatal(err)
		}
		if err := s.db.Create(t.Context(), &provider.OauthToken{
			ClientId: clientID, ClientAuth: auth, Sub: "did:plc:revoketestsubjectxxxxxxx",
			Parameters: provider.ParRequest{Scope: "atproto", DpopJkt: &proof.JKT},
			ExpiresAt:  time.Now().Add(time.Hour), Token: "access", RefreshToken: "refresh",
		}, nil).Error; err != nil {
			t.Fatal(err)
		}
	}
	_, bound, err := s.oauthProvider.AuthenticateClient(t.Context(), cc.credentials(cc.assertion(t, nil)), proof, nil)
	if err != nil {
		t.Fatal(err)
	}
	otherKey := *bound
	otherKey.Jkt = "another-key"
	public := provider.ClientAuth{Method: "none"}
	plain := func(id string) url.Values { return url.Values{"client_id": {id}, "token": {"refresh"}} }
	authenticated := func() url.Values {
		f := plain(cc.id)
		f.Set("client_assertion_type", constants.ClientAssertionTypeJwtBearer)
		f.Set("client_assertion", cc.assertion(t, nil))
		return f
	}

	for _, tt := range []struct {
		name     string
		clientID string
		auth     provider.ClientAuth
		form     url.Values
		proof    string
		revoked  bool
	}{
		{"confidential, authenticated", cc.id, *bound, authenticated(), proofBy(dpopKey), true},
		{"confidential, no proof", cc.id, *bound, authenticated(), "", true},
		{"confidential, not authenticated", cc.id, *bound, plain(cc.id), proofBy(dpopKey), false},
		{"confidential, session of another key", cc.id, otherKey, authenticated(), proofBy(dpopKey), false},
		{"confidential, named by another client", cc.id, *bound, plain("http://localhost"), "", false},
		{"public, named by a client that can't be fetched", "http://localhost", public, plain("https://gone.invalid/client.json"), "", false},
		{"public", "http://localhost", public, plain("http://localhost"), proofBy(dpopKey), true},
		{"public, no proof", "http://localhost", public, plain("http://localhost"), "", true},
		{"public, unreadable proof", "http://localhost", public, plain("http://localhost"), "junk", true},
		{"public, proof by another key", "http://localhost", public, plain("http://localhost"), newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/revoke", nil), false},
		{"public, metadata gone", "https://gone.invalid/client.json", public, plain("https://gone.invalid/client.json"), "", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			session(tt.clientID, tt.auth)
			w := postRevoke(t, s, tt.form, tt.proof)
			if w.Code != 200 || strings.TrimSpace(w.Body.String()) != "{}" {
				t.Errorf("%d %q, want 200 {}", w.Code, w.Body.String())
			}
			if revoked := countOauthTokens(t, s) == 0; revoked != tt.revoked {
				t.Errorf("revoked = %v, want %v", revoked, tt.revoked)
			}
		})
	}
}

// A revocation request that can't be read is an error, as on the reference.
func TestRevokeRequestErrors(t *testing.T) {
	s, _ := endpointTestServer(t)
	assertOauthError(t, postRevoke(t, s, url.Values{"client_id": {"http://localhost"}}, ""), 400, "invalid_request",
		"Invalid request payload: Required at body.token, or Required at body.token")
	w := postRevoke(t, s, url.Values{"token": {"x"}}, "")
	assertOauthError(t, w, 400, "invalid_request", "Client credentials missing: Required at body.client_id; Invalid literal value, expected \""+constants.ClientAssertionTypeJwtBearer+"\" at body.client_assertion_type; Required at body.client_assertion, or Required at body.client_id; Required at body.client_secret, or Required at body.client_id")

	r := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader("token=x"))
	r.Header.Set("Content-Type", "text/plain")
	w = httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	assertOauthError(t, w, 415, "invalid_request", "Unsupported content-type: text/plain")
}
