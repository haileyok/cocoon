package client

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/bluesky-social/gttp"
	"github.com/haileyok/cocoon/internal/helpers"
)

// The OAuth client manager fetches request-controlled URLs (client_id and
// jwks_uri) when a client registers. These fetches must not reach loopback,
// private, link-local, or CGNAT addresses. A URL that names such an address is
// refused as written. A name that resolves to one is refused by the HTTP client,
// helpers.NewSafeFetchClient() in production, when it connects.

// newRecordingServer starts a loopback HTTP server that counts every request.
func newRecordingServer(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func TestClientFetchesRefusePrivateAddresses(t *testing.T) {
	srv, hits := newRecordingServer(t)
	m := NewManager(ManagerArgs{Cli: helpers.NewSafeFetchClient()})

	for _, url := range []string{srv.URL + "/c.json", "http://10.255.255.1:1/c.json", "https://10.255.255.1/c.json", "https://[fd00::1]/c.json"} {
		if _, err := m.GetClient(t.Context(), url); err == nil {
			t.Errorf("metadata fetched from %s", url)
		}
		if _, err := m.getClientJwks(t.Context(), testClientID, url); err == nil {
			t.Errorf("jwks fetched from %s", url)
		}
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("loopback server received %d requests", got)
	}
}

// The manager's own copy of the HTTP client has to keep the SSRF filter.
func TestManagerKeepsSSRFFilter(t *testing.T) {
	srv, hits := newRecordingServer(t)
	m := NewManager(ManagerArgs{Cli: helpers.NewSafeFetchClient()})

	for _, url := range []string{srv.URL, "http://10.255.255.1:1/"} {
		resp, err := m.cli.Get(url)
		if err == nil {
			resp.Body.Close()
		}
		if !errors.Is(err, gttp.ErrBlockedByIPPolicy) {
			t.Errorf("%s: err = %v, want gttp.ErrBlockedByIPPolicy", url, err)
		}
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("loopback server received %d requests; SSRF filter should block before dialing", got)
	}
}
