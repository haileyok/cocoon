package server

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// TestCORS pins the headers the reference PDS sends, on the server as New
// builds it.
func TestCORS(t *testing.T) {
	s := newServerFromArgs(t, "test")
	const wanted = "authorization,atproto-proxy"
	standard := map[string]string{
		"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET,HEAD,PUT,PATCH,POST,DELETE",
		"Access-Control-Allow-Headers": wanted, "Access-Control-Max-Age": "86400", "Vary": "Access-Control-Request-Headers",
	}
	oauth := map[string]string{
		"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "*",
		"Access-Control-Allow-Headers": "Content-Type,DPoP", "Access-Control-Max-Age": "86400",
	}
	simple := map[string]string{"Access-Control-Allow-Origin": "*"}
	for _, tc := range []struct {
		method, path string
		status       int
		want         map[string]string
	}{
		{"OPTIONS", "/xrpc/com.atproto.server.createSession", 204, standard},
		{"OPTIONS", "/xrpc/app.bsky.feed.getTimeline", 204, standard},
		{"OPTIONS", "/.well-known/oauth-protected-resource", 204, standard},
		{"OPTIONS", "/nothing/here", 204, standard},
		{"OPTIONS", "/.well-known/oauth-authorization-server", 200, oauth},
		{"OPTIONS", "/oauth/par", 200, oauth},
		{"OPTIONS", "/oauth/token", 200, oauth},
		{"GET", "/xrpc/com.atproto.server.describeServer", 200, simple},
		{"GET", "/xrpc/com.atproto.server.createSession", 400, simple},
		{"GET", "/xrpc/not..valid", 400, simple},
		{"GET", "/.well-known/oauth-authorization-server", 200, oauth},
		{"GET", "/oauth/jwks", 200, oauth},
		{"GET", "/nothing/here", 404, simple},
		{"GET", "/account/signin", 200, map[string]string{}},
		{"OPTIONS", "/account/signin", 204, map[string]string{}},
		{"GET", "/oauth/authorize", 400, map[string]string{}},
	} {
		for _, origin := range []string{"", "https://app.example"} {
			r := httptest.NewRequest(tc.method, tc.path, nil)
			if origin != "" {
				r.Header.Set("Origin", origin)
			}
			r.Header.Set("Access-Control-Request-Method", "POST")
			r.Header.Set("Access-Control-Request-Headers", wanted)
			w := httptest.NewRecorder()
			s.echo.ServeHTTP(w, r)
			got := map[string]string{}
			for name, values := range w.Header() {
				if strings.HasPrefix(name, "Access-Control-") || name == "Vary" && tc.method == http.MethodOptions {
					got[name] = strings.Join(values, ", ")
				}
			}
			if w.Code != tc.status || !reflect.DeepEqual(got, tc.want) {
				t.Errorf("%s %s from %q: %d %v, want %d %v", tc.method, tc.path, origin, w.Code, got, tc.status, tc.want)
			}
		}
	}
}
