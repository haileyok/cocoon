package server

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/provider"
)

// parParams are the parameters of a valid request from a public client.
func parParams() map[string]any {
	return map[string]any{
		"client_id":             "http://localhost",
		"response_type":         "code",
		"code_challenge":        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		"code_challenge_method": "S256",
		"state":                 "state-1",
		"redirect_uri":          "http://127.0.0.1/",
		"scope":                 "atproto",
	}
}

func pushParBody(t *testing.T, s *Server, contentType, body string) *httptest.ResponseRecorder {
	t.Helper()
	headers := map[string]string{"DPoP": newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil)}
	if contentType != "" {
		headers["Content-Type"] = contentType
	}
	c, rec := newRequestContext(http.MethodPost, "/oauth/par", body, headers)
	if contentType == "" {
		c.Request().Header.Del("Content-Type")
	}
	if err := s.handleOauthPar(c); err != nil {
		t.Fatal(err)
	}
	return rec
}

func pushParJSON(t *testing.T, s *Server, params map[string]any) *httptest.ResponseRecorder {
	t.Helper()
	b, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	return pushParBody(t, s, "application/json", string(b))
}

func assertOauthError(t *testing.T, rec *httptest.ResponseRecorder, status int, code, description string) {
	t.Helper()
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("%d %s: %v", rec.Code, rec.Body.String(), err)
	}
	if rec.Code != status || body["error"] != code || body["error_description"] != description || len(body) != 2 {
		t.Errorf("got %d %v\nwant %d %s: %s", rec.Code, body, status, code, description)
	}
}

// latestAuthRequest returns the parameters PAR stored last.
func latestAuthRequest(t *testing.T, s *Server) provider.ParRequest {
	t.Helper()
	var req provider.OauthAuthorizationRequest
	if err := s.db.Raw(t.Context(), "SELECT * FROM oauth_authorization_requests ORDER BY id DESC LIMIT 1", nil).Scan(&req).Error; err != nil {
		t.Fatal(err)
	}
	return req.Parameters
}

// PAR refuses what the reference refuses, with its codes and descriptions.
func TestParErrors(t *testing.T) {
	const orRequestObject = ", or Required at body.request, or Required at body.request"
	missing := "Client credentials missing: Required at body.client_id; Invalid literal value, expected \"" + constants.ClientAssertionTypeJwtBearer + "\" at body.client_assertion_type; Required at body.client_assertion, or Required at body.client_id; Required at body.client_secret, or Required at body.client_id"
	s := newTestServer(t)
	attachOauthProvider(t, s)
	for _, tt := range []struct {
		name string
		// set replaces parameters; nil removes one.
		set               map[string]any
		code, description string
	}{
		{"no client_id", map[string]any{"client_id": nil}, "invalid_client", missing},
		{"empty client_id", map[string]any{"client_id": ""}, "invalid_client", "Client credentials missing: String must contain at least 1 character(s) at body.client_id"},
		{"no response_type", map[string]any{"response_type": nil}, "invalid_request", "Invalid authorization request: Required at body.response_type" + orRequestObject},
		{"response_type", map[string]any{"response_type": "bogus"}, "invalid_request", "Invalid authorization request: Invalid enum value. Expected 'code' | 'token' | 'none' | 'code id_token token' | 'code id_token' | 'code token' | 'id_token token' | 'id_token', received 'bogus' at body.response_type" + orRequestObject},
		{"response_type the client lacks", map[string]any{"response_type": "token"}, "invalid_request", `Invalid response_type "token" requested by the client`},
		{"response_mode", map[string]any{"response_mode": "bogus"}, "invalid_request", "Invalid authorization request: Invalid enum value. Expected 'query' | 'fragment' | 'form_post', received 'bogus' at body.response_mode" + orRequestObject},
		{"display", map[string]any{"display": "bogus"}, "invalid_request", "Invalid authorization request: Invalid enum value. Expected 'page' | 'popup' | 'touch' | 'wap', received 'bogus' at body.display" + orRequestObject},
		{"prompt", map[string]any{"prompt": "bogus"}, "invalid_request", "Invalid authorization request: Invalid enum value. Expected 'none' | 'login' | 'consent' | 'select_account' | 'create', received 'bogus' at body.prompt" + orRequestObject},
		{"two problems", map[string]any{"prompt": "bogus", "scope": "a  b"}, "invalid_request", "Invalid authorization request: Invalid OAuth scope at body.scope; Invalid enum value. Expected 'none' | 'login' | 'consent' | 'select_account' | 'create', received 'bogus' at body.prompt" + orRequestObject},
		{"state type", map[string]any{"state": 1}, "invalid_request", "Invalid authorization request: Expected string, received number at body.state" + orRequestObject},
		{"malformed scope", map[string]any{"scope": "atproto  x"}, "invalid_request", "Invalid authorization request: Invalid OAuth scope at body.scope"},
		{"localhost redirect_uri", map[string]any{"redirect_uri": "http://localhost/cb"}, "invalid_request", `Invalid authorization request: Use of "localhost" hostname is not allowed (RFC 8252), use a loopback IP such as "127.0.0.1" instead at body.redirect_uri`},
		{"redirect_uri scheme", map[string]any{"redirect_uri": "javascript:alert(1)"}, "invalid_request", `Invalid authorization request: URL must use the "https:" or "http:" protocol, or a private-use URI scheme (RFC 8252) at body.redirect_uri`},
		{"unregistered redirect_uri", map[string]any{"redirect_uri": "https://evil.example/cb"}, "invalid_request", "Invalid redirect_uri https://evil.example/cb"},
		{"undeclared scope", map[string]any{"scope": "atproto transition:email"}, "invalid_scope", `Scope "transition:email" is not declared in the client metadata`},
		{"no scope", map[string]any{"scope": nil}, "invalid_scope", `The "atproto" scope is required`},
		{"prompt=none", map[string]any{"prompt": "none"}, "invalid_request", "Public clients are not allowed to use silent-sign-on"},
		{"nonce", map[string]any{"nonce": "n"}, "invalid_request", `Unsupported "nonce" parameter`},
		{"claims", map[string]any{"claims": map[string]any{}}, "invalid_request", `Unsupported "claims" parameter`},
		{"authorization_details", map[string]any{"authorization_details": []any{map[string]any{"type": "x"}}}, "invalid_request", `Client Metadata does not declare any "authorization_details"`},
		{"authorization_details type", map[string]any{"authorization_details": "x"}, "invalid_request", "Invalid authorization request: Expected array, received string at body.authorization_details" + orRequestObject},
		{"max_age", map[string]any{"max_age": "-1"}, "invalid_request", "Invalid authorization request: Number must be greater than or equal to 0 at body.max_age"},
		{"login_hint", map[string]any{"login_hint": "Not A Handle"}, "invalid_request", `Invalid login_hint "not a handle"`},
		{"no code_challenge", map[string]any{"code_challenge": nil, "code_challenge_method": nil}, "invalid_request", "Use of PKCE is required"},
		{"code_challenge_method alone", map[string]any{"code_challenge": nil}, "invalid_request", "code_challenge is required when code_challenge_method is provided"},
		{"no code_challenge_method", map[string]any{"code_challenge_method": nil}, "invalid_request", `atproto requires use of "S256" code_challenge_method`},
		{"plain", map[string]any{"code_challenge_method": "plain"}, "invalid_request", `atproto requires use of "S256" code_challenge_method`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			params := parParams()
			for k, v := range tt.set {
				if params[k] = v; v == nil {
					delete(params, k)
				}
			}
			assertOauthError(t, pushParJSON(t, s, params), 400, tt.code, tt.description)
		})
	}
	if n := countAuthRequests(t, s); n != 0 {
		t.Errorf("%d refused requests were stored", n)
	}
}

// A dpop_jkt naming another key than the proof's is a 401, as on the reference.
func TestParDpopJktMismatch(t *testing.T) {
	s := newTestServer(t)
	attachOauthProvider(t, s)
	params := parParams()
	params["dpop_jkt"] = "another-key"
	rec := pushParJSON(t, s, params)
	assertOauthError(t, rec, 401, "invalid_token", "Invalid DPoP key binding")
	if got, want := rec.Header().Get("WWW-Authenticate"), dpopAlgsParam+`, error="invalid_token", error_description="Invalid DPoP key binding"`; got != want {
		t.Errorf("WWW-Authenticate = %s", got)
	}
}

// Bodies that can't be read get the reference's 415, 400 and 413. The route
// is served in full, since a server-wide limit applies to bodies too.
func TestParBodies(t *testing.T) {
	s, _ := endpointTestServer(t)
	form := parForm("http://127.0.0.1/")
	for _, tt := range []struct {
		name, contentType, body string
		status                  int
		description             string
	}{
		{"text", "text/plain", form, 415, "Unsupported content-type: text/plain"},
		{"no content type", "", form, 415, "Unsupported content-type: application/octet-stream"},
		{"charset", "application/json; charset=latin1", "{}", 415, "Unsupported charset"},
		{"not JSON", "application/json", "{", 400, "Invalid JSON"},
		{"over 100 KiB", "application/json", `"` + strings.Repeat("x", oauthBodyLimit) + `"`, 413, "Payload too large"},
		{"over the server's own limit", "application/json", `"` + strings.Repeat("x", 2*defaultBodyLimit) + `"`, 413, "Payload too large"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/oauth/par", strings.NewReader(tt.body))
			if tt.contentType != "" {
				r.Header.Set("Content-Type", tt.contentType)
			}
			w := httptest.NewRecorder()
			s.echo.ServeHTTP(w, r)
			assertOauthError(t, w, tt.status, "invalid_request", tt.description)
		})
	}
	for _, contentType := range []string{"application/x-www-form-urlencoded; charset=UTF-8", "application/x-www-form-urlencoded"} {
		if rec := pushParBody(t, s, contentType, form); rec.Code != 201 {
			t.Errorf("%s: %d %s", contentType, rec.Code, rec.Body.String())
		}
	}
	// Of a repeated field, the last counts.
	if rec := pushParBody(t, s, "application/x-www-form-urlencoded", form+"&state=last"); rec.Code != 201 {
		t.Errorf("repeated field: %d %s", rec.Code, rec.Body.String())
	} else if state := latestAuthRequest(t, s).State; state == nil || *state != "last" {
		t.Errorf("state = %v, want the last one sent", state)
	}
}

// PAR writes its row itself. Every column holds what gorm would have stored, also one
// that is added to the model later.
func TestParRowAsGormStoresIt(t *testing.T) {
	eachDatabase(t, func(t *testing.T, backend string, newServer func(*testing.T) *Server) {
		s := newServer(t)
		attachOauthProvider(t, s)
		before := time.Now()
		if rec := pushParJSON(t, s, parParams()); rec.Code != 201 {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
		var req provider.OauthAuthorizationRequest
		if err := s.db.Client().First(&req).Error; err != nil {
			t.Fatal(err)
		}
		if req.CreatedAt.Before(before.Add(-time.Millisecond)) || req.CreatedAt.After(time.Now()) || !req.UpdatedAt.Equal(req.CreatedAt) {
			t.Errorf("created %s, updated %s, asked for at %s", req.CreatedAt, req.UpdatedAt, before)
		}
		id := req.ID
		// Only what PAR sets. The rest is up to gorm.
		req = provider.OauthAuthorizationRequest{
			CreatedAt: req.CreatedAt, UpdatedAt: req.UpdatedAt, ClientId: "http://localhost",
			ClientAuth: req.ClientAuth, Parameters: req.Parameters, ExpiresAt: req.ExpiresAt, RequestId: "by-gorm",
		}
		if err := s.db.Create(t.Context(), &req, nil).Error; err != nil {
			t.Fatal(err)
		}
		columns, err := s.db.Client().Migrator().ColumnTypes(&req)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range columns {
			if c.Name() == "id" || c.Name() == "request_id" {
				continue
			}
			value := c.Name() + "::text"
			if backend == "sqlite" {
				value = "typeof(" + c.Name() + ") || ' ' || CAST(" + c.Name() + " AS TEXT)"
			}
			var stored [2]*string
			for i, id := range []uint{id, req.ID} {
				if err := s.db.Client().Raw("SELECT "+value+" FROM oauth_authorization_requests WHERE id = ?", id).Row().Scan(&stored[i]); err != nil {
					t.Fatal(err)
				}
			}
			if !reflect.DeepEqual(stored[0], stored[1]) {
				t.Errorf("%s: PAR stored %s, gorm %s", c.Name(), strings.TrimSpace(deref(stored[0])), strings.TrimSpace(deref(stored[1])))
			}
		}
		if len(columns) < 15 {
			t.Errorf("compared only %d columns", len(columns))
		}
	})
}

func deref(s *string) string {
	if s == nil {
		return "NULL"
	}
	return *s
}

// state, and redirect_uri for a client with only one, may be left out. What
// PAR fills in or changes is in the stored request.
func TestParStoredRequest(t *testing.T) {
	s := newTestServer(t)
	attachOauthProvider(t, s)

	one := parParams()
	one["client_id"] = "http://localhost?" + url.Values{"redirect_uri": {"http://127.0.0.1/cb"}}.Encode()
	delete(one, "state")
	delete(one, "redirect_uri")
	one["login_hint"] = "Alice.Example.COM"
	one["unknown"] = []int{1}
	one["prompt"] = "select_account"
	if rec := pushParJSON(t, s, one); rec.Code != 201 {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	got := latestAuthRequest(t, s)
	if got.State != nil || got.RedirectURI != "http://127.0.0.1/cb" || got.LoginHint == nil || *got.LoginHint != "alice.example.com" || got.Prompt == nil || *got.Prompt != "select_account" {
		t.Errorf("stored %+v", got)
	}
	// With nothing to say about state, the redirect back says nothing.
	redirect := s.authorizeRedirectURL(&got, url.Values{"code": {"c"}})
	if strings.Contains(redirect, "state") {
		t.Errorf("redirect %s mentions a state the client didn't send", redirect)
	}

	two := maps.Clone(one)
	two["client_id"] = "http://localhost?" + url.Values{"redirect_uri": {"http://127.0.0.1/a", "http://127.0.0.1/b"}}.Encode()
	assertOauthError(t, pushParJSON(t, s, two), 400, "invalid_request", "redirect_uri is required")
}

// A request or session stored by an earlier version reads back as it was.
func TestParRequestReadsOldRows(t *testing.T) {
	var p provider.ParRequest
	old := `{"ClientID":"http://localhost","client_id":"http://localhost","response_type":"code","code_challenge":"c","code_challenge_method":"S256","state":"s","redirect_uri":"http://127.0.0.1/","scope":"atproto","dpop_jkt":"k"}`
	if err := p.Scan([]byte(old)); err != nil {
		t.Fatal(err)
	}
	if p.ClientID != "http://localhost" || p.State == nil || *p.State != "s" || p.CodeChallenge == nil || *p.CodeChallenge != "c" ||
		p.RedirectURI != "http://127.0.0.1/" || p.Scope != "atproto" || p.DpopJkt == nil || *p.DpopJkt != "k" || p.Prompt != nil {
		t.Errorf("read %+v", p)
	}
}
