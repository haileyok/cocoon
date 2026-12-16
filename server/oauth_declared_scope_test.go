package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// A client may only request scopes it declares in its metadata. The loopback
// client "http://localhost" declares only "atproto".
func TestUndeclaredScopeRejected(t *testing.T) {
	for _, scope := range []string{"atproto transition:generic", "atproto repo:*", "atproto include:com.evilapp.auth"} {
		t.Run("par "+scope, func(t *testing.T) {
			s := newTestServer(t)
			attachOauthProvider(t, s)
			form, _ := url.ParseQuery(parForm("http://127.0.0.1/"))
			form.Set("scope", scope)
			c, rec := newRequestContext(http.MethodPost, "/oauth/par", form.Encode(), map[string]string{
				"Content-Type": "application/x-www-form-urlencoded",
				"DPoP":         newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil),
			})
			if err := s.handleOauthPar(c); err != nil {
				c.Error(err)
			}
			assertUndeclaredScopeRejected(t, s, rec)
		})
		t.Run("authorize "+scope, func(t *testing.T) {
			s := newTestServer(t)
			attachOauthProvider(t, s)
			form, _ := url.ParseQuery(parForm("http://127.0.0.1/"))
			form.Set("scope", scope)
			c, rec := newRequestContext(http.MethodGet, "/oauth/authorize?"+form.Encode(), "", nil)
			if err := s.handleOauthAuthorizeGet(c); err != nil {
				c.Error(err)
			}
			// The authorize endpoint takes only a request_uri from PAR, so
			// it refuses the bare parameters before looking at the scope.
			var body map[string]string
			_ = json.Unmarshal(rec.Body.Bytes(), &body)
			if rec.Code != 400 || body["error"] != "invalid_request" || body["error_description"] != "Pushed authorization request required" {
				t.Fatalf("expected 400 invalid_request (PAR required), got %d %s", rec.Code, rec.Body.String())
			}
			if n := countAuthRequests(t, s); n != 0 {
				t.Fatalf("authorize persisted %d authorization requests", n)
			}
		})
	}

	// The same scope is accepted from a client that declares it.
	s := newTestServer(t)
	attachOauthProvider(t, s)
	form, _ := url.ParseQuery(parForm("http://127.0.0.1/"))
	form.Set("client_id", "http://localhost?scope="+url.QueryEscape("atproto transition:generic"))
	form.Set("scope", "atproto transition:generic")
	c, rec := newRequestContext(http.MethodPost, "/oauth/par", form.Encode(), map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"DPoP":         newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil),
	})
	if err := s.handleOauthPar(c); err != nil {
		c.Error(err)
	}
	if rec.Code != 201 {
		t.Fatalf("declared scope rejected: %d %s", rec.Code, rec.Body.String())
	}
}

func assertUndeclaredScopeRejected(t *testing.T, s *Server, rec *httptest.ResponseRecorder) {
	t.Helper()
	var body map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != 400 || body["error"] != "invalid_scope" {
		t.Fatalf("expected 400 invalid_scope, got %d %s", rec.Code, rec.Body.String())
	}
	if n := countAuthRequests(t, s); n != 0 {
		t.Fatalf("undeclared scope persisted %d authorization requests", n)
	}
}
