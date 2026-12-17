package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The pages that lead to consent have to say which site the user is about to let
// in. The name is whatever the client says it is; the host isn't.
func TestOauthPagesShowTheClientsHost(t *testing.T) {
	for _, name := range []string{"Bank of Everything", ""} {
		t.Run("name="+name, func(t *testing.T) {
			s, acct := recoveryServer(t)
			s.loadTemplates()
			attachOauthProvider(t, s)
			addTestTOTP(t, s, acct.Did)

			var origin string
			origin = serveClientDocs(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"client_id":"%[1]s/c.json","client_uri":"%[1]s","client_name":%[2]q,"redirect_uris":["%[1]s/cb"],"scope":"atproto",
					"response_types":["code"],"grant_types":["authorization_code"],"token_endpoint_auth_method":"none","dpop_bound_access_tokens":true}`, origin, name)
			}))
			host := strings.TrimPrefix(origin, "https://")
			query := url.Values{"client_id": {origin + "/c.json"}, "request_uri": {"urn:ietf:params:oauth:request_uri:req-abc"}}.Encode()

			check := func(page, body string) {
				t.Helper()
				_, card, _ := strings.Cut(body, `<div class="auth-head">`)
				card, _, _ = strings.Cut(card, "</div>")
				if !strings.Contains(card, host) || !strings.Contains(card, name) {
					t.Errorf("%s page doesn't show %q and %s:\n%s", page, name, host, card)
				}
				if name == "" && strings.Contains(card, origin) {
					t.Errorf("%s page shows a URL as the name:\n%s", page, card)
				}
			}

			w := browserDo(s, nil, "GET", "/account/signin?"+query, nil)
			check("sign-in", w.Body.String())
			w = sameOriginPost(s, sessionCookieFrom(s, w, nil), "/account/signin", url.Values{
				"username": {acct.Handle}, "password": {acct.Password}, "query_params": {query},
			})
			w = browserDo(s, sessionCookieFrom(s, w, nil), "GET", "/account/signin/verify", nil)
			check("second factor", w.Body.String())
		})
	}
}

func TestClientHostIsWhatBrowsersUse(t *testing.T) {
	for id, want := range map[string]string{
		"https://app.dev/c.json":         "app.dev",
		"https://App.Dev:443/c.json":     "app.dev",
		"http://localhost?scope=atproto": "localhost",
		// Cyrillic "а": shown as it is, this would pass for apple.com.
		"https://аpple.com/c.json": "xn--pple-43d.com",
		"nonsense":                 "nonsense",
	} {
		if got := clientHost(id); got != want {
			t.Errorf("clientHost(%q) = %q, want %q", id, got, want)
		}
	}
}
