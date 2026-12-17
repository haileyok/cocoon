package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/identity"
)

const testAppView = "did:web:appview.test#bsky_appview"

// upstreamCall is a request a fakeUpstream received.
type upstreamCall struct {
	method, host, path, query, body string
	header                          http.Header
	contentLength                   int64
	// aud and lxm are the service token's. Both are empty without one.
	aud, lxm string
}

// fakeUpstream stands in for every service a server proxies to.
type fakeUpstream struct {
	mu    sync.Mutex
	calls []upstreamCall
}

// take returns the requests received since the last take.
func (u *fakeUpstream) take() []upstreamCall {
	u.mu.Lock()
	defer u.mu.Unlock()
	calls := u.calls
	u.calls = nil
	return calls
}

// newUpstreamServer returns a server whose AppView is testAppView, an account
// on it with its session header, and the upstream that every service's endpoint
// leads to. docs maps further DIDs to their services, as "#id" to endpoint, or
// to type, space and endpoint.
func newUpstreamServer(t *testing.T, docs map[string]map[string]string, answer http.HandlerFunc) (*Server, *testAccount, map[string]string, *fakeUpstream) {
	t.Helper()
	up := &fakeUpstream{}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		call := upstreamCall{method: r.Method, host: r.Host, path: r.URL.Path, query: r.URL.RawQuery, body: string(body), header: r.Header.Clone(), contentLength: r.ContentLength}
		if token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
			claims := jwt.MapClaims{}
			_, _, _ = new(jwt.Parser).ParseUnverified(token, claims)
			call.aud, _ = claims["aud"].(string)
			call.lxm, _ = claims["lxm"].(string)
		}
		up.mu.Lock()
		up.calls = append(up.calls, call)
		up.mu.Unlock()
		answer(w, r)
	}))
	t.Cleanup(upstream.Close)

	s, account := endpointTestServer(t)
	s.config.FallbackProxy = testAppView
	s.proxyHTTPClient = proxyTestHTTPClient(t, upstream)
	cache := identity.NewMemCache(100)
	put := func(did string, services map[string]string) {
		doc := &identity.DidDoc{Id: did}
		for id, endpoint := range services {
			service := identity.DidDocService{Id: id, ServiceEndpoint: endpoint}
			if typ, endpoint, ok := strings.Cut(endpoint, " "); ok {
				service.Type, service.ServiceEndpoint = typ, endpoint
			}
			doc.Service = append(doc.Service, service)
		}
		if err := cache.PutDoc(did, doc); err != nil {
			t.Fatal(err)
		}
	}
	put("did:web:appview.test", map[string]string{"#bsky_appview": "https://203.0.113.10"})
	for did, services := range docs {
		put(did, services)
	}
	s.passport = identity.NewPassport(upstream.Client(), cache)
	return s, account, sessionHeader(t, s, account.Did), up
}

// answerJSON is an upstream that always answers 200 with body.
func answerJSON(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, body)
	}
}

// The route used to have no session middleware, so every queryLabels was
// refused for lack of a scope.
func TestQueryLabelsIsProxied(t *testing.T) {
	const path = "/xrpc/com.atproto.label.queryLabels"
	s, _, auth, up := newUpstreamServer(t, map[string]map[string]string{
		"did:web:labeler.test": {"#atproto_labeler": "https://203.0.113.11"},
	}, answerJSON(`{"labels":[]}`))
	for header, want := range map[string]string{"": "did:web:appview.test", "did:web:labeler.test#atproto_labeler": "did:web:labeler.test"} {
		auth["atproto-proxy"] = header
		w := serve(s, "GET", path+"?uriPatterns=*", "", auth)
		if w.Code != 200 || w.Body.String() != `{"labels":[]}` {
			t.Fatalf("header %q: %d %s", header, w.Code, w.Body)
		}
		calls := up.take()
		if len(calls) != 1 || calls[0].path != path || calls[0].query != "uriPatterns=*" || calls[0].aud != want || calls[0].lxm != "com.atproto.label.queryLabels" {
			t.Fatalf("header %q: upstream saw %+v", header, calls)
		}
	}
	if w := serve(s, "GET", path+"?uriPatterns=*", "", nil); w.Code != 401 || len(up.take()) != 0 {
		t.Fatalf("without a session: %d %s", w.Code, w.Body)
	}
}
