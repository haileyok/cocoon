package client

import (
	"slices"
	"testing"
)

func TestLoopbackClientID(t *testing.T) {
	both := []string{"http://127.0.0.1/", "http://[::1]/"}
	for _, tt := range []struct {
		id        string
		scope     string
		redirects []string
		refused   string // the description, or "invalid" for the usual one
	}{
		{id: "http://localhost", scope: "atproto", redirects: both},
		{id: "http://localhost/", scope: "atproto", redirects: both},
		{id: "http://localhost?", scope: "atproto", redirects: both},
		{id: "http://localhost/?scope=atproto+transition%3Ageneric", scope: "atproto transition:generic", redirects: both},
		{id: "http://localhost?redirect_uri=http%3A%2F%2F127.0.0.1%3A8080%2Fcb&redirect_uri=http://[::1]/cb", scope: "atproto", redirects: []string{"http://127.0.0.1:8080/cb", "http://[::1]/cb"}},

		{id: "http://localhost:8080", refused: "invalid"},
		{id: "http://localhost/cb", refused: "invalid"},
		{id: "http://localhost#x", refused: "invalid"},
		{id: "http://localhost//", refused: "invalid"},
		{id: "http://localhost.evil.dev", refused: "invalid"},
		{id: "http://localhost@evil.dev", refused: "invalid"},
		{id: "http://LOCALHOST", refused: "invalid"},
		{id: "https://localhost", refused: "invalid"},
		{id: "http://127.0.0.1", refused: "invalid"},
		{id: "http://localhost?foo=bar", refused: "invalid"},
		{id: "http://localhost?client_name=Bank", refused: "invalid"},
		{id: "http://localhost?scope=", refused: "invalid"},
		{id: "http://localhost?scope=atproto&scope=openid", refused: "invalid"},
		{id: "http://localhost?redirect_uri=http://localhost/cb", refused: "invalid"},
		{id: "http://localhost?redirect_uri=https://127.0.0.1/cb", refused: "invalid"},
		{id: "http://localhost?redirect_uri=http://evil.dev/cb", refused: "invalid"},
		{id: "http://localhost?redirect_uri=", refused: "invalid"},
		{id: "http://localhost?scope=openid", refused: `Invalid loopback client id "http://localhost?scope=openid": ATProto Loopback ClientID must include "atproto" scope`},
		{id: "http://localhost?scope=atproto+atproto", refused: `Duplicate scope "atproto"`},
	} {
		t.Run(tt.id, func(t *testing.T) {
			m, requests := testManager(nil)
			c, err := m.GetClient(t.Context(), tt.id)
			if len(*requests) != 0 {
				t.Errorf("requested %v", *requests)
			}
			if tt.refused != "" {
				if tt.refused == "invalid" {
					tt.refused = `Invalid client ID "` + tt.id + `"`
				}
				wantOAuthError(t, err, "invalid_client_metadata", tt.refused)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := c.Metadata; got.ClientID != tt.id || got.Scope != tt.scope || !slices.Equal(got.RedirectURIs, tt.redirects) || got.ApplicationType != "native" || got.TokenEndpointAuthMethod != "none" {
				t.Errorf("got %+v", got)
			}
		})
	}
}
