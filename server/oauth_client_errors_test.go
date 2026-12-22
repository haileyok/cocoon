package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/oauth/client"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/provider"
)

type failingTransport struct{ err error }

func (f failingTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

// postOauthForm sends form with a fresh proof to the PAR or token endpoint.
func postOauthForm(t *testing.T, s *Server, path string, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	ctx, rec := newRequestContext(http.MethodPost, path, form.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"DPoP":         newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+path, nil),
	})
	handler := s.handleOauthPar
	if path == "/oauth/token" {
		handler = s.handleOauthToken
	}
	if err := handler(ctx); err != nil {
		ctx.Error(err)
	}
	return rec
}

func wantOauthError(t *testing.T, rec *httptest.ResponseRecorder, status int, code, description string) {
	t.Helper()
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body %s: %v", rec.Body, err)
	}
	if rec.Code != status || len(body) != 2 || body["error"] != code || body["error_description"] != description {
		t.Errorf("got %d %s\nwant %d %s: %s", rec.Code, rec.Body, status, code, description)
	}
}

// A lookup failure says what this server saw when it connected to an address the
// caller chose. The reference passes on a few fixed texts and nothing else.
func TestOauthClientLookupErrorsAreNotLeaked(t *testing.T) {
	const clientID = "https://app.oauth-client.dev/client-metadata.json"
	secret := errors.New("dial tcp 10.1.2.3:443: x509: certificate is valid for vault.internal")
	for _, path := range []string{"/oauth/par", "/oauth/token"} {
		t.Run(path, func(t *testing.T) {
			s := newTestServer(t)
			attachOauthProviderWith(t, s, func(a *provider.Args) {
				a.ClientManagerArgs = client.ManagerArgs{Cli: &http.Client{Transport: failingTransport{secret}}, Logger: s.logger}
			})
			form, _ := url.ParseQuery(parForm("https://app.oauth-client.dev/callback"))
			form.Set("client_id", clientID)
			form.Set("grant_type", "authorization_code")
			form.Set("code", "cod-unknown")
			wantOauthError(t, postOauthForm(t, s, path, form), 400, "invalid_client_metadata",
				`Unable to obtain client metadata for "`+clientID+`"`)
		})
	}
}

// Client authentication failures get the reference's code and text (client.ts
// authenticate, with jose's messages).
func TestOauthClientAuthenticationErrors(t *testing.T) {
	const failed = `Validation of "client_assertion" failed: `
	const none = `client authentication method "private_key_jwt" required a "client_assertion"`
	for _, tt := range []struct {
		name        string
		claims      func(jwt.MapClaims)
		form        func(url.Values)
		code        string
		description string
	}{
		{"no assertion", nil, func(f url.Values) { f.Del("client_assertion"); f.Del("client_assertion_type") }, "invalid_request", none},
		{"no assertion type", nil, func(f url.Values) { f.Del("client_assertion_type") }, "invalid_request", none},
		{"not a JWT", nil, func(f url.Values) { f.Set("client_assertion", "nonsense") }, "invalid_request", none},
		{"bad signature", nil, func(f url.Values) {
			a := f.Get("client_assertion")
			f.Set("client_assertion", a[:strings.LastIndex(a, ".")+1]+strings.Repeat("A", 86))
		}, "invalid_client", failed + "signature verification failed"},
		{"no iss", func(c jwt.MapClaims) { delete(c, "iss") }, nil, "invalid_client", failed + `missing required "iss" claim`},
		{"no jti", func(c jwt.MapClaims) { delete(c, "jti") }, nil, "invalid_client", failed + `missing required "jti" claim`},
		{"wrong iss", func(c jwt.MapClaims) { c["iss"] = "https://x.dev/" }, nil, "invalid_client", failed + `unexpected "iss" claim value`},
		{"wrong sub", func(c jwt.MapClaims) { c["sub"] = "https://x.dev/" }, nil, "invalid_client", failed + `unexpected "sub" claim value`},
		{"wrong aud", func(c jwt.MapClaims) { c["aud"] = "https://x.dev" }, nil, "invalid_client", failed + `unexpected "aud" claim value`},
		{"expired", func(c jwt.MapClaims) { c["exp"] = 1 }, nil, "invalid_client", failed + `"exp" claim timestamp check failed`},
		{"too old", func(c jwt.MapClaims) { c["iat"] = 1 }, nil, "invalid_client", failed + `"iat" claim timestamp check failed (too far in the past)`},
		{"from the future", func(c jwt.MapClaims) { c["iat"] = int64(99999999999) }, nil, "invalid_client", failed + `"iat" claim timestamp check failed (it should be in the past)`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestServer(t)
			attachOauthProvider(t, s)
			c := newConfidentialClient(t)
			form, _ := url.ParseQuery(parForm("https://example.com/callback"))
			form.Set("client_id", c.id)
			form.Set("client_assertion_type", constants.ClientAssertionTypeJwtBearer)
			form.Set("client_assertion", c.assertion(t, tt.claims))
			if tt.form != nil {
				tt.form(form)
			}
			wantOauthError(t, postOauthForm(t, s, "/oauth/par", form), 400, tt.code, tt.description)
		})
	}
}
