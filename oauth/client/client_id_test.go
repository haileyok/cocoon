package client

import (
	"net/http"
	"strings"
	"testing"
)

// A client_id is checked before anything is requested from the address in it.
// Expected texts are the reference's.
func TestClientIDShape(t *testing.T) {
	unobtainable := func(id, why string) string { return `Unable to obtain client metadata for "` + id + `": ` + why }
	for _, tt := range []struct{ id, code, description string }{
		{"garbage", "invalid_client_metadata", unobtainable("garbage", "Invalid URL")},
		{"did:web:app.dev", "invalid_client_metadata", unobtainable("did:web:app.dev", `URL must use the "https:" or "http:" protocol`)},
		{"https://", "invalid_client_metadata", unobtainable("https://", "Invalid URL")},
		{"http://app.dev/c.json", "", ""},
		{"http://127.0.0.1/c.json", "", ""},
		{"http://localhost:3000/", "", ""},
		{"https://app.dev", "", ""},
		{"https://app.dev/", "", ""},
		{"https://app.dev/oauth/", "", ""},
		{"https://app.dev/a/../c.json", "", ""},
		{"https://app.dev/a/%2e%2e/c.json", "", ""},
		{"https://app.dev/./c.json", "", ""},
		{"https://app.dev\\c.json", "", ""},
		{"https://app.dev/c.json#frag", "", ""},
		{"https://user:pass@app.dev/c.json", "", ""},
		{"https://good.dev@evil.dev/c.json", "", ""},
		{"https://127.0.0.1/c.json", "", ""},
		{"https://10.0.0.1/c.json", "", ""},
		{"https://[::1]/c.json", "", ""},
		{"https://localhost/c.json", "", ""},
		{"https://intranet/c.json", "", ""},
		{"https://printer.local/c.json", "", ""},
		{"https://app.test/c.json", "invalid_client_id", "The client_id's TLD must not be a local hostname"},
		{"https://app.localhost/c.json", "invalid_client_id", "The client_id's TLD must not be a local hostname"},
		{"https://app.dev:8443/c.json", "invalid_client_metadata", unobtainable("https://app.dev:8443/c.json", "Custom https: ports not allowed")},
		{"https://example.com/c.json", "invalid_client_metadata", unobtainable("https://example.com/c.json", "Forbidden hostname")},
		{"https://a.example.org/c.json", "invalid_client_metadata", unobtainable("https://a.example.org/c.json", "Forbidden hostname")},
	} {
		t.Run(tt.id, func(t *testing.T) {
			if tt.code == "" {
				tt.code, tt.description = "invalid_client_metadata", `Invalid client ID "`+tt.id+`"`
			}
			m := NewManager(ManagerArgs{Cli: &http.Client{Transport: handlerTransport{http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				t.Errorf("requested %s", r.URL)
			})}}})
			_, err := m.GetClient(t.Context(), tt.id)
			wantOAuthError(t, err, tt.code, tt.description)
		})
	}
}

// The reference takes these, so they have to keep working. The metadata is
// fetched from, and has to name, the normal form of the URL; the client goes by
// what it sent.
func TestClientIDForms(t *testing.T) {
	for id, normal := range map[string]string{
		"https://app.oauth-client.dev/client-metadata.json":     "https://app.oauth-client.dev/client-metadata.json",
		"https://App.OAuth-Client.dev/client-metadata.json":     "https://app.oauth-client.dev/client-metadata.json",
		"https://app.oauth-client.dev:443/client-metadata.json": "https://app.oauth-client.dev/client-metadata.json",
		"https://bücher.dev/c.json":                             "https://xn--bcher-kva.dev/c.json",
		"https://app.dev/c.json?app=1":                          "https://app.dev/c.json?app=1",
		"https://a_b.dev/oauth":                                 "https://a_b.dev/oauth",
		"https://app.dev/c.json?":                               "https://app.dev/c.json?",
		"https://app.dev/c.json#":                               "https://app.dev/c.json#",
	} {
		t.Run(id, func(t *testing.T) {
			var fetched []string
			m := NewManager(ManagerArgs{Cli: &http.Client{Transport: handlerTransport{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fetched = append(fetched, r.URL.String())
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(strings.ReplaceAll(publicClient, testClientID, normal)))
			})}}})
			for range 2 {
				c, err := m.GetClient(t.Context(), id)
				if err != nil {
					t.Fatal(err)
				}
				if c.Metadata.ClientID != id {
					t.Errorf("client is %s, want %s", c.Metadata.ClientID, id)
				}
			}
			if c, err := m.GetClient(t.Context(), normal); err != nil || c.Metadata.ClientID != normal {
				t.Errorf("normal form: %v, %v", c, err)
			}
			// A fragment is never sent.
			if got := strings.Join(fetched, " "); got != strings.TrimSuffix(normal, "#") {
				t.Errorf("fetched %s, want %s once", got, normal)
			}
		})
	}
}
