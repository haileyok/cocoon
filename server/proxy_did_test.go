package server

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/haileyok/cocoon/identity"
)

// The atproto-proxy DID used to be pasted into the PLC directory URL as is,
// so a crafted header chose the path and query requested from that host.
func TestProxyHeaderDidReachesNoOtherPath(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	plc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.RequestURI)
		mu.Unlock()
		w.WriteHeader(404)
	}))
	t.Cleanup(plc.Close)
	s := newTestServer(t)
	s.passport = identity.NewPassport(nil, identity.NewMemCache(10), identity.WithPlcURL(plc.URL))

	for _, header := range []string{
		"did:plc:aaaa/../../admin/secret?drop=1#svc",
		"did:plc:aaaa%2F..%2Fadmin#svc",
		"did:plc:abcdefghijklmnopqrstuvwx#svc#other",
		"did:plc:abcdefghijklmnopqrstuvwx#",
		"did:plc:abcdefghijklmnopqrstuvwx #svc",
		"#svc",
	} {
		e, _ := newRequestContext(http.MethodGet, "/xrpc/app.bsky.actor.getProfile", "", map[string]string{"atproto-proxy": header})
		if _, _, _, err := s.getAtprotoProxyEndpointFromRequest(e); err == nil {
			t.Errorf("%q: accepted", header)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 0 {
		t.Fatalf("PLC host was asked for %q", seen)
	}

	// A well-formed DID is still looked up, at its own path.
	e, _ := newRequestContext(http.MethodGet, "/xrpc/app.bsky.actor.getProfile", "", map[string]string{"atproto-proxy": "did:plc:abcdefghijklmnopqrstuvwx#svc"})
	mu.Unlock()
	_, _, _, _ = s.getAtprotoProxyEndpointFromRequest(e)
	mu.Lock()
	if len(seen) != 1 || seen[0] != "/did:plc:abcdefghijklmnopqrstuvwx" {
		t.Fatalf("PLC host was asked for %q, want /did:plc:abcdefghijklmnopqrstuvwx", seen)
	}
}
