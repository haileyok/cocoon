package client

import "testing"

// A native app listens on whatever port the system gives it, so a loopback
// redirect URI registered without a port matches any (RFC 8252 §7.3). The
// expectations are those of the reference's compareRedirectUri.
func TestIsRedirectURIAllowed(t *testing.T) {
	for _, tt := range []struct {
		registered, requested string
		want                  bool
	}{
		{"https://app.dev/cb", "https://app.dev/cb", true},
		{"https://app.dev/cb", "https://app.dev/cb?x=1", false},
		{"https://app.dev/cb", "https://app.dev:8443/cb", false},
		{"https://app.dev/cb", "https://app.dev/CB", false},
		{"dev.app:/cb", "dev.app:/cb", true},
		{"dev.app:/cb", "dev.app:/other", false},

		{"http://127.0.0.1/cb", "http://127.0.0.1/cb", true},
		{"http://127.0.0.1/cb", "http://127.0.0.1:49152/cb", true},
		{"http://[::1]/cb", "http://[::1]:49152/cb", true},
		{"http://127.0.0.1", "http://127.0.0.1:49152/", true},
		{"http://127.0.0.1/cb?a=b", "http://127.0.0.1:49152/cb?a=b", true},
		{"http://127.0.0.1:8080/cb", "http://127.0.0.1:8080/cb", true},

		{"http://127.0.0.1:8080/cb", "http://127.0.0.1:49152/cb", false},
		{"http://127.0.0.1:8080/cb", "http://127.0.0.1/cb", false},
		{"http://127.0.0.1/cb", "http://127.0.0.1:49152/other", false},
		{"http://127.0.0.1/cb", "http://127.0.0.1:49152/cb?a=b", false},
		{"http://127.0.0.1/cb", "http://127.0.0.1:49152/cb#f", false},
		{"http://127.0.0.1/cb", "http://u@127.0.0.1:49152/cb", false},
		{"http://127.0.0.1/cb", "https://127.0.0.1:49152/cb", false},
		{"http://127.0.0.1/cb", "http://[::1]:49152/cb", false},
		{"http://127.0.0.1/cb", "http://localhost:49152/cb", false},
		{"http://127.0.0.1/cb", "http://127.0.0.1.evil.dev/cb", false},
		{"http://127.0.0.1/cb", "http://evil.dev:49152/cb", false},
		{"http://127.0.0.1/cb", "", false},
	} {
		c := &Client{Metadata: &Metadata{RedirectURIs: []string{"https://other.dev/", tt.registered}}}
		if got := c.IsRedirectURIAllowed(tt.requested); got != tt.want {
			t.Errorf("registered %s, requested %s: %v, want %v", tt.registered, tt.requested, got, tt.want)
		}
	}
}

func TestNativeClientLoopbackRedirects(t *testing.T) {
	native := func(uris ...string) map[string]any {
		return map[string]any{"application_type": "native", "redirect_uris": uris}
	}
	c, err := lookUp(t, testClientID, native("http://127.0.0.1/cb", "http://[::1]/cb"))
	if err != nil {
		t.Fatal(err)
	}
	for _, uri := range []string{"http://127.0.0.1:49152/cb", "http://[::1]:49152/cb"} {
		if !c.IsRedirectURIAllowed(uri) {
			t.Errorf("%s refused", uri)
		}
	}
}
