package server

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

// The metadata names what the server takes, as the reference does, apart from
// request objects and prompt=create, which Cocoon has no support for.
func TestOauthMetadata(t *testing.T) {
	s, _ := endpointTestServer(t)
	get := func(path, cacheControl string) map[string]any {
		t.Helper()
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if got := w.Header().Get("Cache-Control"); w.Code != 200 || got != cacheControl {
			t.Errorf("%s: %d, Cache-Control %q, want 200, %q", path, w.Code, got, cacheControl)
		}
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	get("/.well-known/oauth-protected-resource", "")
	get("/oauth/jwks", "max-age=300")
	metadata := get("/.well-known/oauth-authorization-server", "max-age=300")

	algs := []any{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES256K", "ES384", "ES512"}
	for field, want := range map[string]any{
		"token_endpoint_auth_signing_alg_values_supported": algs,
		"dpop_signing_alg_values_supported":                algs,
		"prompt_values_supported":                          []any{"none", "login", "consent", "select_account"},
		"request_parameter_supported":                      false,
		"request_object_signing_alg_values_supported":      nil,
	} {
		if got := metadata[field]; !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %v, want %v", field, got, want)
		}
	}

	routes := map[string]bool{}
	for _, r := range s.echo.Routes() {
		routes[r.Path] = true
	}
	for field, v := range metadata {
		u, ok := v.(string)
		if !ok || !strings.HasSuffix(field, "_endpoint") && field != "jwks_uri" {
			continue
		}
		if parsed, err := url.Parse(u); err != nil || !routes[parsed.Path] {
			t.Errorf("%s = %q, which the server doesn't serve", field, u)
		}
	}
}
