package server

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/oauth"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/provider"
)

// A client that didn't register the refresh_token grant gets no refresh token,
// as from the reference. Several such sessions can exist at once.
func TestTokenWithoutRefreshGrant(t *testing.T) {
	s, account := endpointTestServer(t)
	for _, code := range []string{"code-1", "code-2"} {
		auth, form := authorizationCodeFixture(t, s, account)
		auth.RequestId, auth.Code = code, &code
		form.Set("code", code)
		verifier, challenge := testPKCE(code)
		auth.Parameters.CodeChallenge = challenge
		form.Set("code_verifier", verifier)
		auth.ClientAuth = confidentialClientFixture(t, s, form, []string{"authorization_code"})
		auth.ClientId = form.Get("client_id")
		if err := s.db.Create(t.Context(), &auth, nil).Error; err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, authorizationCodeRequest(t, s, form))
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || w.Code != 200 || body["access_token"] == "" {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		if token, ok := body["refresh_token"]; ok {
			t.Errorf("got refresh_token %v", token)
		}
	}
}

// The token endpoint refuses what the reference refuses, with its code and
// descriptions. OAuth clients go by the code; the old answers had none.
func TestTokenRequestErrors(t *testing.T) {
	missing := "Client credentials missing: Required at body.client_id; Invalid literal value, expected \"" + constants.ClientAssertionTypeJwtBearer + "\" at body.client_assertion_type; Required at body.client_assertion, or Required at body.client_id; Required at body.client_secret, or Required at body.client_id"
	s, account := endpointTestServer(t)
	exchange := seedExchangeCodes(t, s, account, nil, "code-1")
	for _, tt := range []struct {
		name        string
		set         map[string]string // "" removes the field
		description string
	}{
		{"no client_id", map[string]string{"client_id": ""}, missing},
		{"no grant_type", map[string]string{"grant_type": ""}, "Invalid request payload: Invalid discriminator value. Expected 'authorization_code' | 'refresh_token' | 'password' | 'client_credentials' at body.grant_type"},
		{"password", map[string]string{"grant_type": "password"}, `Grant type "password" is not supported by the server`},
		{"client_credentials", map[string]string{"grant_type": "client_credentials"}, `Grant type "client_credentials" is not supported by the server`},
		{"no code or redirect_uri", map[string]string{"code": "", "redirect_uri": ""}, "Invalid request payload: Required at body.code; Required at body.redirect_uri"},
		{"short verifier", map[string]string{"code_verifier": "short"}, "Invalid request payload: String must contain at least 43 character(s) at body.code_verifier"},
		{"malformed code", map[string]string{"code": "zzz"}, "Invalid code: String must contain exactly 68 character(s) at code; Invalid code format at code"},
		{"unknown code", map[string]string{"code": oauth.GenerateCode()}, "Invalid code"},
		{"no refresh_token", map[string]string{"grant_type": "refresh_token"}, "Invalid request payload: Required at body.refresh_token"},
		{"malformed refresh_token", map[string]string{"grant_type": "refresh_token", "refresh_token": "zzz"}, "Invalid refresh token: String must contain exactly 68 character(s) at refresh_token; Invalid refresh token format at refresh_token"},
		{"unknown refresh_token", map[string]string{"grant_type": "refresh_token", "refresh_token": oauth.GenerateRefreshToken()}, "Invalid refresh token"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			form := exchange("code-1", "")
			for k, v := range tt.set {
				if form.Set(k, v); v == "" {
					form.Del(k)
				}
			}
			w := tokenRequest(t, s, form, "")
			assertOauthError(t, w, 400, "invalid_grant", tt.description)
			assertOauthResponseHeaders(t, s, w)
		})
	}
	// The routes' middleware names the header too.
	w := tokenRequest(t, s, url.Values{}, "")
	if got := w.Header().Values("Access-Control-Expose-Headers"); len(got) != 1 {
		t.Errorf("Access-Control-Expose-Headers: %q, want one", got)
	}
	// None of these named the code and its client correctly, so it's still good.
	if w := tokenRequest(t, s, exchange("code-1", ""), ""); w.Code != 200 {
		t.Errorf("valid exchange afterwards: %d %s", w.Code, w.Body.String())
	}

	r := httptest.NewRequest("POST", "/oauth/token", strings.NewReader("grant_type=refresh_token"))
	r.Header.Set("Content-Type", "text/plain")
	w = httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	assertOauthError(t, w, 415, "invalid_request", "Unsupported content-type: text/plain")
}

// Why a scope can't be issued is told without the resolver's own words, which
// can name internal addresses.
func TestTokenUnresolvableScope(t *testing.T) {
	for _, scope := range []string{"atproto include:com.example.gone", "atproto space:com.example.gone"} {
		s, account := endpointTestServer(t)
		s.scopeResolver = stubResolver{}
		s.spaceTypes = declaredSpaceTypes{}
		auth, form := authorizationCodeFixture(t, s, account)
		auth.Parameters.Scope = scope
		if err := s.db.Create(t.Context(), &auth, nil).Error; err != nil {
			t.Fatal(err)
		}
		assertOauthError(t, tokenRequest(t, s, form, ""), 400, "invalid_request", "Unable to resolve Lexicon schema com.example.gone")
	}
}

// A PKCE challenge works for one code only, as on the reference. A request
// that leaves the code for a retry doesn't use the challenge up either.
func TestTokenCodeChallengeReuse(t *testing.T) {
	s, account := endpointTestServer(t)
	exchange := seedExchangeCodes(t, s, account, nil, "code-1", "code-2")
	verifier, challenge := testPKCE("code-1")
	var second provider.OauthAuthorizationRequest
	if err := s.db.First(t.Context(), &second, "code = ?", "code-2").Error; err != nil {
		t.Fatal(err)
	}
	second.Parameters.CodeChallenge = challenge
	if err := s.db.Exec(t.Context(), "UPDATE oauth_authorization_requests SET parameters = ? WHERE code = ?", nil, second.Parameters, "code-2").Error; err != nil {
		t.Fatal(err)
	}
	form := exchange("code-2", "")
	form.Set("code_verifier", verifier)
	proof := newTestDpopProofWithKey(t, s, "POST", "https://"+testHostname+"/oauth/token", nil, s.privateKey)
	if w := tokenRequest(t, s, exchange("code-1", ""), proof); w.Code != 200 {
		t.Fatalf("first exchange: %d %s", w.Code, w.Body.String())
	}
	assertOauthError(t, tokenRequest(t, s, form, proof), 401, "invalid_dpop_proof", "DPoP proof replayed")
	if n := countAuthRequests(t, s); n != 1 {
		t.Fatalf("a replayed proof left %d codes, want 1", n)
	}
	assertOauthError(t, tokenRequest(t, s, form, ""), 400, "invalid_grant", "Code challenge already used")
	if n := countAuthRequests(t, s); n != 0 {
		t.Errorf("%d codes left", n)
	}
	if n := countOauthTokens(t, s); n != 1 {
		t.Errorf("%d sessions, want only the first", n)
	}
}
