package server

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
)

// clientDocs holds the sites of the OAuth clients in this package's tests, by
// host. A real client_id is a public https URL, and the client manager refuses
// anything else, so tests can't use a local server's address for one.
var (
	clientDocs     sync.Map // host -> http.Handler
	clientDocsNext atomic.Int64
)

// clientDocsHTTP is the HTTP client test OAuth providers look clients up with. It
// never uses the network: a host without a site does not exist.
var clientDocsHTTP = &http.Client{Transport: clientDocsTransport{}}

type clientDocsTransport struct{}

func (clientDocsTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	h, ok := clientDocs.Load(r.URL.Host)
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: r.URL.Host, IsNotFound: true}
	}
	rec := httptest.NewRecorder()
	h.(http.Handler).ServeHTTP(rec, r)
	resp := rec.Result()
	resp.Request = r
	return resp, nil
}

// serveClientDocs gives h a host of its own and returns its origin.
func serveClientDocs(t *testing.T, h http.Handler) string {
	t.Helper()
	host := fmt.Sprintf("app%d.oauth-client.dev", clientDocsNext.Add(1))
	clientDocs.Store(host, h)
	t.Cleanup(func() { clientDocs.Delete(host) })
	return "https://" + host
}
