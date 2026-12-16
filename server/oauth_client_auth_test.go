package server

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/dpop"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

// confidentialClient is a private_key_jwt client whose metadata is served by
// a local HTTP server, so the provider resolves it like a real client.
type confidentialClient struct {
	id  string
	key *ecdsa.PrivateKey
	jkt string
}

func newConfidentialClient(t *testing.T) *confidentialClient {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := jwk.FromRaw(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Set(jwk.KeyIDKey, "client-key"); err != nil {
		t.Fatal(err)
	}
	thumb, err := pub.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	metadata := map[string]any{
		"redirect_uris": []string{"https://example.com/callback"}, "response_types": []string{"code"},
		"grant_types": []string{"authorization_code", "refresh_token"}, "scope": "atproto", "application_type": "web",
		"token_endpoint_auth_method": "private_key_jwt", "token_endpoint_auth_signing_alg": "ES256",
		"dpop_bound_access_tokens": true, "jwks": map[string]any{"keys": []any{pub}},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(metadata)
	}))
	t.Cleanup(srv.Close)
	id := srv.URL + "/client-metadata.json"
	metadata["client_id"] = id
	return &confidentialClient{id: id, key: priv, jkt: base64.RawURLEncoding.EncodeToString(thumb)}
}

// assertion signs a client assertion with valid claims, after edit has had a
// chance to change them.
func (c *confidentialClient) assertion(t *testing.T, edit func(jwt.MapClaims)) string {
	t.Helper()
	claims := jwt.MapClaims{
		"iss": c.id, "sub": c.id, "aud": "https://" + testHostname,
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
		"jti": helpers.RandomVarchar(20),
	}
	if edit != nil {
		edit(claims)
	}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["kid"] = "client-key"
	signed, err := token.SignedString(c.key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func (c *confidentialClient) credentials(assertion string) provider.AuthenticateClientRequestBase {
	assertionType := constants.ClientAssertionTypeJwtBearer
	return provider.AuthenticateClientRequestBase{
		ClientID:            c.id,
		ClientAssertionType: &assertionType,
		ClientAssertion:     &assertion,
	}
}

// TestClientAssertionClaims checks "iss" and "aud" as the reference does
// (client.ts jwtVerify: issuer and subject are the client_id; audience must
// include the authorization server's issuer).
func TestClientAssertionClaims(t *testing.T) {
	s := newTestServer(t)
	attachOauthProvider(t, s)
	c := newConfidentialClient(t)
	issuer := "https://" + testHostname

	for _, tt := range []struct {
		name    string
		edit    func(jwt.MapClaims)
		wantErr bool
	}{
		{name: "valid", edit: nil},
		{name: "array aud with issuer", edit: func(c jwt.MapClaims) { c["aud"] = []string{"https://other.example", issuer} }},
		{name: "missing aud", edit: func(c jwt.MapClaims) { delete(c, "aud") }, wantErr: true},
		{name: "empty aud", edit: func(c jwt.MapClaims) { c["aud"] = "" }, wantErr: true},
		{name: "foreign aud", edit: func(c jwt.MapClaims) { c["aud"] = "https://other.example" }, wantErr: true},
		{name: "array aud without issuer", edit: func(c jwt.MapClaims) { c["aud"] = []string{"https://other.example"} }, wantErr: true},
		{name: "wrong iss", edit: func(c jwt.MapClaims) { c["iss"] = "https://attacker.example/client-metadata.json" }, wantErr: true},
		{name: "missing iss", edit: func(c jwt.MapClaims) { delete(c, "iss") }, wantErr: true},
		{name: "wrong sub", edit: func(c jwt.MapClaims) { c["sub"] = "https://attacker.example/client-metadata.json" }, wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := s.oauthProvider.AuthenticateClient(t.Context(), c.credentials(c.assertion(t, tt.edit)), nil, &provider.AuthenticateClientOptions{AllowMissingDpopProof: true})
			if tt.wantErr && err == nil {
				t.Fatal("client assertion accepted, want rejection")
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("client assertion rejected: %v", err)
			}
		})
	}
}

// TestClientAssertionReplay verifies that an accepted client assertion cannot
// be used again (oauth-provider.ts authenticateClient: replayManager.uniqueAuth),
// at PAR or at the token endpoint.
func TestClientAssertionReplay(t *testing.T) {
	s := newTestServer(t)
	attachOauthProvider(t, s)
	c := newConfidentialClient(t)
	opts := &provider.AuthenticateClientOptions{AllowMissingDpopProof: true}
	use := func(cc *confidentialClient, assertion string, consume func(string, *provider.ClientAuth) error) error {
		client, auth, err := s.oauthProvider.AuthenticateClient(t.Context(), cc.credentials(assertion), nil, opts)
		if err != nil {
			return err
		}
		return consume(client.Metadata.ClientID, auth)
	}
	par, token := s.oauthProvider.ConsumeParAssertion, s.oauthProvider.ConsumeTokenAssertion

	assertion := c.assertion(t, nil)
	if err := use(c, assertion, par); err != nil {
		t.Fatalf("first use rejected: %v", err)
	}
	for name, consume := range map[string]func(string, *provider.ClientAuth) error{"par": par, "token": token} {
		if err := use(c, assertion, consume); err == nil || !strings.Contains(err.Error(), "jti reused") {
			t.Fatalf("replayed client assertion at %s: err = %v, want jti reused", name, err)
		}
	}
	// A fresh assertion from the same client is still accepted.
	if err := use(c, c.assertion(t, nil), token); err != nil {
		t.Fatalf("fresh assertion rejected: %v", err)
	}
	// The jti is scoped to the client: another client may use the same value.
	other := newConfidentialClient(t)
	jti := "shared-jti"
	if err := use(c, c.assertion(t, func(m jwt.MapClaims) { m["jti"] = jti }), par); err != nil {
		t.Fatal(err)
	}
	if err := use(other, other.assertion(t, func(m jwt.MapClaims) { m["jti"] = jti }), par); err != nil {
		t.Fatalf("another client's jti collided: %v", err)
	}
}

// TestClientAssertionReplayAtPar drives the replay through the PAR endpoint:
// an attacker who captures a pushed authorization request cannot push another.
func TestClientAssertionReplayAtPar(t *testing.T) {
	s := newTestServer(t)
	attachOauthProvider(t, s)
	c := newConfidentialClient(t)

	form, err := url.ParseQuery(parForm("https://example.com/callback"))
	if err != nil {
		t.Fatal(err)
	}
	form.Set("client_id", c.id)
	form.Set("client_assertion_type", constants.ClientAssertionTypeJwtBearer)
	form.Set("client_assertion", c.assertion(t, nil))

	push := func() *httptest.ResponseRecorder {
		proof := newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil)
		ctx, rec := newRequestContext(http.MethodPost, "/oauth/par", form.Encode(), map[string]string{
			"Content-Type": "application/x-www-form-urlencoded",
			"DPoP":         proof,
		})
		if err := s.handleOauthPar(ctx); err != nil {
			ctx.Error(err)
		}
		return rec
	}
	if rec := push(); rec.Code != 201 {
		t.Fatalf("first push: %d %s", rec.Code, rec.Body.String())
	}
	// Each push carries a fresh DPoP proof, so only the assertion repeats.
	rec := push()
	var body struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != 400 || body.Error != "invalid_grant" || !strings.Contains(body.Description, "jti reused") {
		t.Fatalf("replayed push: %d %s, want 400 for a reused jti", rec.Code, rec.Body.String())
	}
	if n := countAuthRequests(t, s); n != 1 {
		t.Fatalf("expected one authorization request row, got %d", n)
	}
}

// TestClientAssertionKeyNotDpopKey verifies that a DPoP proof signed with the
// client assertion key is refused (oauth-provider.ts authenticateClient).
func TestClientAssertionKeyNotDpopKey(t *testing.T) {
	s := newTestServer(t)
	attachOauthProvider(t, s)
	c := newConfidentialClient(t)

	_, _, err := s.oauthProvider.AuthenticateClient(t.Context(), c.credentials(c.assertion(t, nil)), &dpop.Proof{JKT: c.jkt}, nil)
	if err == nil {
		t.Fatal("DPoP proof signed with the client assertion key accepted")
	}
	_, _, err = s.oauthProvider.AuthenticateClient(t.Context(), c.credentials(c.assertion(t, nil)), &dpop.Proof{JKT: "a-different-key-thumbprint"}, nil)
	if err != nil {
		t.Fatalf("DPoP proof with a separate key rejected: %v", err)
	}
}

// TestRevokeChecksDpopKeyAgainstAssertionKey verifies that the revocation
// endpoint keeps the DPoP proof (its htu is the request path, which CheckProof
// resolves against the server's hostname, as PAR and token do) and so applies
// the rule that a client must not sign DPoP with its assertion key.
func TestRevokeChecksDpopKeyAgainstAssertionKey(t *testing.T) {
	s := newTestServer(t)
	var logs bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))
	attachOauthProvider(t, s)
	c := newConfidentialClient(t)

	revoke := func(dpopKey *ecdsa.PrivateKey) string {
		logs.Reset()
		form := url.Values{
			"client_id": {c.id}, "token": {"unknown-token"},
			"client_assertion_type": {constants.ClientAssertionTypeJwtBearer},
			"client_assertion":      {c.assertion(t, nil)},
		}
		proof := newTestDpopProofWithKey(t, s, http.MethodPost, "https://"+testHostname+"/oauth/revoke", nil, dpopKey)
		ctx, rec := newRequestContext(http.MethodPost, "/oauth/revoke", form.Encode(), map[string]string{
			"Content-Type": "application/x-www-form-urlencoded",
			"DPoP":         proof,
		})
		if err := s.handleOauthRevoke(ctx); err != nil {
			ctx.Error(err)
		}
		if rec.Code != 200 {
			t.Fatalf("revoke: %d %s", rec.Code, rec.Body.String())
		}
		return logs.String()
	}

	if out := revoke(c.key); !strings.Contains(out, "different key than the client assertion") {
		t.Fatalf("DPoP proof signed with the assertion key was not refused at revoke; logs:\n%s", out)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if out := revoke(other); strings.Contains(out, "dpop") || strings.Contains(out, "could not authenticate") {
		t.Fatalf("valid revoke logged a problem:\n%s", out)
	}
}

// TestAuthorizeRequiresPar verifies that the authorization endpoint refuses
// requests without a request_uri, as require_pushed_authorization_requests
// advertises (oauth-provider.ts processAuthorizationRequest), and stores
// nothing for them.
func TestAuthorizeRequiresPar(t *testing.T) {
	s := newTestServer(t)
	attachOauthProvider(t, s)

	q := url.Values{
		"client_id": {"http://localhost"}, "response_type": {"code"},
		"code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"}, "code_challenge_method": {"S256"},
		"state": {"st"}, "redirect_uri": {"http://127.0.0.1/"}, "scope": {"atproto"},
	}
	c, rec := newRequestContext(http.MethodGet, "/oauth/authorize?"+q.Encode(), "", nil)
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("direct authorization request reached the session layer: %v", r)
			}
		}()
		if err := s.handleOauthAuthorizeGet(c); err != nil {
			c.Error(err)
		}
	}()
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("direct authorization request: %d %s, want 400", rec.Code, rec.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] != "invalid_request" {
		t.Fatalf("expected invalid_request: %s", rec.Body.String())
	}
	if n := countAuthRequests(t, s); n != 0 {
		t.Fatalf("%d authorization requests stored", n)
	}
}

// TestHandleOauthParAtprotoRequestChecks covers request-manager.ts validate()'s
// atproto checks: response_type "code", "atproto" scope required, and
// "openid" refused.
func TestHandleOauthParAtprotoRequestChecks(t *testing.T) {
	for _, tt := range []struct {
		name, param, value, wantError string
	}{
		{"token response_type", "response_type", "token", "invalid_request"},
		{"code id_token response_type", "response_type", "code id_token", "invalid_request"},
		{"missing atproto scope", "scope", "transition:generic", "invalid_scope"},
		{"atproto as substring only", "scope", "atprotox", "invalid_scope"},
		{"openid scope", "scope", "atproto openid", "invalid_scope"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestServer(t)
			attachOauthProvider(t, s)

			form, err := url.ParseQuery(parForm("http://127.0.0.1/"))
			if err != nil {
				t.Fatal(err)
			}
			form.Set(tt.param, tt.value)
			proof := newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil)
			c, rec := newRequestContext(http.MethodPost, "/oauth/par", form.Encode(), map[string]string{
				"Content-Type": "application/x-www-form-urlencoded",
				"DPoP":         proof,
			})
			if err := s.handleOauthPar(c); err != nil {
				c.Error(err)
			}
			if rec.Code != 400 {
				t.Fatalf("%s=%q: %d %s, want 400", tt.param, tt.value, rec.Code, rec.Body.String())
			}
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["error"] != tt.wantError {
				t.Fatalf("expected %s: %s", tt.wantError, rec.Body.String())
			}
			if strings.TrimSpace(body["error_description"]) == "" {
				t.Fatal("expected an error_description")
			}
			if n := countAuthRequests(t, s); n != 0 {
				t.Fatalf("%d authorization requests stored", n)
			}
		})
	}
}
