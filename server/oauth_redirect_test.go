package server

import (
	"net/url"
	"testing"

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
