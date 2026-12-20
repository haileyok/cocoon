package client

import "testing"

func TestNativeIPv6LoopbackMetadata(t *testing.T) {
	_, err := validateAndParseMetadata("https://example.com/client.json", []byte(`{
		"client_id": "https://example.com/client.json",
		"application_type": "native",
		"redirect_uris": ["http://[::1]/callback"],
		"scope": "atproto",
		"grant_types": ["authorization_code"],
		"response_types": ["code"],
		"dpop_bound_access_tokens": true,
		"token_endpoint_auth_method": "none"
	}`))
	if err != nil {
		t.Fatal(err)
	}
}

func TestNativeLoopbackRedirects(t *testing.T) {
	c := Client{Metadata: &Metadata{
		ApplicationType: "native",
		RedirectURIs: []string{
			"http://127.0.0.1/oauth/callback",
			"http://[::1]/callback?app=cli",
			"http://127.0.0.1:8080/fixed",
			"https://example.com/callback",
		},
	}}
	for _, tt := range []struct {
		uri  string
		want bool
	}{
		{"http://127.0.0.1:48123/oauth/callback", true},
		{"http://[::1]:49152/callback?app=cli", true},
		{"http://127.0.0.1:8080/fixed", true},
		{"http://127.0.0.1:8081/fixed", false},
		{"https://example.com/callback", true},
		{"https://example.com:48123/callback", false},
		{"http://[::1]:48123/oauth/callback", false},
		{"http://[::1]:49152/callback?app=other", false},
		{"http://127.0.0.1:48123/oauth%2Fcallback", false},
		{"http://127.0.0.1:48123/oauth/callback#extra", false},
		{"http://user@127.0.0.1:48123/oauth/callback", false},
		{"http://127.0.0.1:65536/oauth/callback", false},
	} {
		if got := c.IsRedirectURIAllowed(tt.uri); got != tt.want {
			t.Errorf("IsRedirectURIAllowed(%q) = %v, want %v", tt.uri, got, tt.want)
		}
	}
}
