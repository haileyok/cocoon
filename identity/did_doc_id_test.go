package identity

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

const (
	plcDid   = "did:plc:abcdefghijklmnopqrstuvwx"
	otherPlc = "did:plc:zzzzzzzzzzzzzzzzzzzzzzzz"
)

// docServer serves whatever id the test sets, for any path, and records the
// Host headers it was asked with.
type docServer struct {
	mu    sync.Mutex
	id    func(r *http.Request) string
	hosts []string
}

func (d *docServer) handler(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	d.hosts = append(d.hosts, r.Host)
	id := d.id(r)
	d.mu.Unlock()
	json.NewEncoder(w).Encode(DidDoc{
		Id:          id,
		AlsoKnownAs: []string{"at://victim.example.com"},
		Service:     []DidDocService{{Id: "#atproto_pds", Type: "AtprotoPersonalDataServer", ServiceEndpoint: "https://attacker.example.com"}},
	})
}

func (d *docServer) setID(f func(r *http.Request) string) {
	d.mu.Lock()
	d.id = f
	d.mu.Unlock()
}

func fixedID(id string) func(*http.Request) string { return func(*http.Request) string { return id } }

// webPassport returns a Passport whose did:web fetches for example.com (any
// casing) reach a local TLS server. httptest's certificate is valid for
// example.com.
func webPassport(t *testing.T, d *docServer) (*Passport, *MemCache) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(d.handler))
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	}}
	t.Cleanup(client.CloseIdleConnections)
	cache := NewMemCache(10)
	return NewPassport(client, cache), cache
}

func plcPassport(t *testing.T, d *docServer) (*Passport, *MemCache) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(d.handler))
	t.Cleanup(srv.Close)
	cache := NewMemCache(10)
	return NewPassport(srv.Client(), cache, WithPlcURL(srv.URL)), cache
}

func requireMismatch(t *testing.T, p *Passport, cache *MemCache, did string) {
	t.Helper()
	doc, err := p.FetchDoc(context.Background(), did)
	var mismatch *DidDocIdMismatchError
	if !errors.As(err, &mismatch) {
		t.Fatalf("FetchDoc(%s) = %+v, %v; want id mismatch error", did, doc, err)
	}
	if _, ok := cache.GetDoc(did); ok {
		t.Fatalf("mismatched document for %s was cached", did)
	}
	if doc, err := p.FetchDocLive(context.Background(), did); err == nil {
		t.Fatalf("FetchDocLive(%s) accepted %+v", did, doc)
	}
}

func requireAccepted(t *testing.T, p *Passport, cache *MemCache, did string) {
	t.Helper()
	doc, err := p.FetchDoc(context.Background(), did)
	if err != nil || doc.Id != did {
		t.Fatalf("FetchDoc(%s) = %+v, %v; want its document", did, doc, err)
	}
	if cached, ok := cache.GetDoc(did); !ok || cached.Id != did {
		t.Fatalf("document for %s not cached: %+v", did, cached)
	}
}

func TestFetchDocRejectsPlcDocumentForAnotherDid(t *testing.T) {
	for _, id := range []string{otherPlc, "did:web:attacker.example.com", "", "DID:PLC:ABCDEFGHIJKLMNOPQRSTUVWX"} {
		t.Run(id, func(t *testing.T) {
			d := &docServer{id: fixedID(id)}
			p, cache := plcPassport(t, d)
			requireMismatch(t, p, cache, plcDid)

			d.setID(fixedID(plcDid))
			requireAccepted(t, p, cache, plcDid)
		})
	}
}

func TestFetchDocRejectsWebDocumentForAnotherDid(t *testing.T) {
	const did = "did:web:example.com"
	for _, id := range []string{plcDid, "did:web:other.example.com", "did:web:example.com:", ""} {
		t.Run(id, func(t *testing.T) {
			d := &docServer{id: fixedID(id)}
			p, cache := webPassport(t, d)
			requireMismatch(t, p, cache, did)

			d.setID(fixedID(did))
			requireAccepted(t, p, cache, did)
		})
	}
}

// A did:web in another casing names the same host, so it gets the same
// document, whose id is the canonical DID: it must not resolve as a second
// identity, and must not be cached under the variant.
func TestFetchDocRejectsWebCaseVariant(t *testing.T) {
	d := &docServer{id: fixedID("did:web:example.com")}
	p, cache := webPassport(t, d)
	for _, did := range []string{"did:web:EXAMPLE.com", "did:web:Example.Com"} {
		requireMismatch(t, p, cache, did)
	}
	requireAccepted(t, p, cache, "did:web:example.com")
}

// A host can't learn which casing it was asked for, so even one that echoes
// the request's Host into the id answers only for the lowercase DID.
func TestFetchDocWebHostIsLowercased(t *testing.T) {
	d := &docServer{id: func(r *http.Request) string { return "did:web:" + r.Host }}
	p, cache := webPassport(t, d)
	requireMismatch(t, p, cache, "did:web:EXAMPLE.com")
	requireAccepted(t, p, cache, "did:web:example.com")
	for _, h := range d.hosts {
		if h != "example.com" {
			t.Fatalf("server was asked for host %q", h)
		}
	}
}

// An entry put in the cache some other way is not returned for a DID it
// wasn't issued for; the document is fetched instead.
func TestFetchDocIgnoresMismatchedCacheEntry(t *testing.T) {
	d := &docServer{id: fixedID(plcDid)}
	p, cache := plcPassport(t, d)
	if err := cache.PutDoc(plcDid, &DidDoc{Id: otherPlc}); err != nil {
		t.Fatal(err)
	}
	requireAccepted(t, p, cache, plcDid)
	if len(d.hosts) != 1 {
		t.Fatalf("server asked %d times, want 1", len(d.hosts))
	}
}
