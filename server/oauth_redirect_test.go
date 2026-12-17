package server

import (
	"crypto/sha256"
	"encoding/base64"
	"html"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/oauth"
	"github.com/haileyok/cocoon/oauth/provider"
)

func TestAuthorizeRedirectURL(t *testing.T) {
	s := &Server{config: &config{Hostname: testHostname}}
	const iss = "iss=https%3A%2F%2F" + testHostname
	for _, tt := range []struct {
		name, redirectURI string
		state, mode       *string
		want              string
	}{
		{"query by default", "https://app.example/cb", strPtr("st"), nil, "https://app.example/cb?code=c&" + iss + "&state=st"},
		{"query", "https://app.example/cb", strPtr("a b&c"), strPtr("query"), "https://app.example/cb?code=c&" + iss + "&state=a+b%26c"},
		{"fragment", "https://app.example/cb?x=1", strPtr("st"), strPtr("fragment"), "https://app.example/cb?x=1#code=c&" + iss + "&state=st"},
		{"no state", "https://app.example/cb", nil, nil, "https://app.example/cb?code=c&" + iss},
		{"empty state", "https://app.example/cb", strPtr(""), nil, "https://app.example/cb?code=c&" + iss + "&state="},
		{"private-use scheme", "com.example.app:/cb", strPtr("st"), nil, "com.example.app:/cb?code=c&" + iss + "&state=st"},
		{"own query kept as written", "https://app.example/cb?b=%2f;x&a", strPtr("st"), nil, "https://app.example/cb?b=%2f;x&a&code=c&" + iss + "&state=st"},
		{"own state replaced", "https://app.example/cb?foo=1&state=zzz&st%61te=y&iss=evil", strPtr("st"), nil, "https://app.example/cb?foo=1&code=c&" + iss + "&state=st"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := s.authorizeRedirectURL(&provider.ParRequest{RedirectURI: tt.redirectURI, State: tt.state, ResponseMode: tt.mode, ResponseType: "code"}, url.Values{"code": {"c"}})
			if got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

// response_mode=form_post posts the answer to the client from a page that
// submits itself, as the metadata advertises.
func TestAuthorizeFormPost(t *testing.T) {
	s, acct, cookie := manageServer(t)
	const state = `"><script>alert(1)</script>`
	for _, tt := range []struct{ redirectURI, answer, want string }{
		{"https://app.example/callback?x=1&y=2", "accept", "code"},
		{"com.example.app:/callback", "accept", "code"},
		{"https://app.example/callback", "reject", "error"},
	} {
		id := "req-" + tt.answer + tt.redirectURI
		insertAuthRequest(t, s, id, func(req *provider.OauthAuthorizationRequest) {
			req.Parameters.RedirectURI = tt.redirectURI
			req.Parameters.ResponseMode = strPtr("form_post")
			req.Parameters.State = strPtr(state)
		})
		w := sameOriginPost(s, cookie, "/oauth/authorize", url.Values{"request_uri": {oauth.EncodeRequestUri(id)}, "did": {acct.Did}, "accept_or_reject": {tt.answer}})
		body := w.Body.String()
		if w.Code != 200 || strings.Contains(body, state) {
			t.Fatalf("%d %v\n%s", w.Code, w.Header(), body)
		}
		form := regexp.MustCompile(`<form method="post" action="([^"]*)">`).FindStringSubmatch(body)
		if form == nil || html.UnescapeString(form[1]) != tt.redirectURI {
			t.Errorf("form is %v, want it to post to %s", form, tt.redirectURI)
		}
		fields := url.Values{}
		for _, m := range regexp.MustCompile(`name="([^"]+)" value="([^"]*)"`).FindAllStringSubmatch(body, -1) {
			fields.Add(m[1], html.UnescapeString(m[2]))
		}
		if fields.Get(tt.want) == "" || fields.Get("state") != state || fields.Get("iss") != "https://"+testHostname {
			t.Errorf("fields = %v", fields)
		}

		// The browser runs the script only if the policy has its hash.
		script := regexp.MustCompile(`(?s)<script>(.*?)</script>`).FindStringSubmatch(body)
		sum := sha256.Sum256([]byte(script[1]))
		policy := w.Header().Get("Content-Security-Policy")
		if !strings.Contains(policy, "script-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'") || strings.Contains(policy, "form-action") {
			t.Errorf("policy %s doesn't allow the page's script", policy)
		}
	}
}
