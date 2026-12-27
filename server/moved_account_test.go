package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/haileyok/cocoon/identity"
	atcrypto "github.com/jcalabro/atmos/crypto"
)

// testDirectory is a PLC directory that gives every DID the same key, or none
// at all, and counts what it is asked.
type testDirectory struct {
	key   atcrypto.PublicKey
	down  bool
	asked atomic.Int64
}

func (d *testDirectory) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	d.asked.Add(1)
	if d.down {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	time.Sleep(20 * time.Millisecond) // so that requests at once are at once
	did := strings.TrimPrefix(r.URL.Path, "/")
	doc := identity.DidDoc{Id: did}
	if d.key != nil {
		doc.VerificationMethods = []identity.DidDocVerificationMethod{
			{Id: did + "#atproto", Type: "Multikey", Controller: did, PublicKeyMultibase: d.key.Multibase()},
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(doc)
}

// attach has s look DIDs up in d, with nothing but the AppView's remembered.
func (d *testDirectory) attach(t *testing.T, s *Server) {
	t.Helper()
	srv := httptest.NewServer(d)
	t.Cleanup(srv.Close)
	cache := identity.NewMemCache(10)
	if err := cache.PutDoc("did:web:appview.test", &identity.DidDoc{Id: "did:web:appview.test", Service: []identity.DidDocService{
		{Id: "#bsky_appview", ServiceEndpoint: "https://203.0.113.10"},
	}}); err != nil {
		t.Fatal(err)
	}
	s.passport = identity.NewPassport(srv.Client(), cache, identity.WithPlcURL(srv.URL))
}

func setDeactivated(t *testing.T, s *Server, did string, deactivated bool) {
	t.Helper()
	if err := s.db.Exec(context.Background(), "UPDATE repos SET deactivated = ? WHERE did = ?", nil, deactivated, did).Error; err != nil {
		t.Fatal(err)
	}
}

const accountDeactivated = `{"error":"AccountDeactivated","message":"Account is deactivated"}`

// The DID document of an account that has moved away names another key, so no
// service takes a token that is signed here. An app that was still signed in
// here had all of its requests passed on for nothing.
func TestMovedAccountIsNotPassedOn(t *testing.T) {
	// One for each way that a request goes to a service.
	for name, req := range map[string]struct{ verb, path, body string }{
		"no handler here":  {"GET", "/xrpc/app.bsky.feed.searchPosts?q=test", ""},
		"read after write": {"GET", "/xrpc/app.bsky.feed.getTimeline", ""},
		"feed":             {"GET", getFeedPath(testFeed), ""},
		"push":             {"POST", "/xrpc/app.bsky.notification.unregisterPush", `{"appId":"app","token":"t","platform":"ios","serviceDid":"did:web:appview.test"}`},
	} {
		t.Run(name, func(t *testing.T) {
			s, account, auth, up := newUpstreamServer(t, nil, answerJSON(generatorRecord(`"$type":"app.bsky.feed.generator","did":"did:web:generator.test"`)))
			private, err := atcrypto.ParsePrivateK256(account.SigningKey)
			if err != nil {
				t.Fatal(err)
			}
			own, other := private.PublicKey(), newK256Key(t).PublicKey()
			for _, tc := range []struct {
				state       string
				deactivated bool
				directory   *testDirectory
				passedOn    bool
				asked       int64
			}{
				{"active", false, &testDirectory{key: other}, true, 0},
				// The Bluesky app unregisters from push notifications after
				// it has deactivated an account.
				{"deactivated here", true, &testDirectory{key: own}, true, 1},
				{"moved away", true, &testDirectory{key: other}, false, 1},
				{"no key in the document", true, &testDirectory{}, false, 1},
				{"directory down", true, &testDirectory{down: true}, true, 1},
			} {
				t.Run(tc.state, func(t *testing.T) {
					setDeactivated(t, s, account.Did, tc.deactivated)
					tc.directory.attach(t, s)
					w := serve(s, req.verb, req.path, req.body, auth)
					calls := up.take()
					if asked := tc.directory.asked.Load(); asked != tc.asked {
						t.Errorf("the directory was asked %d times, not %d", asked, tc.asked)
					}
					if tc.passedOn {
						if w.Code != 200 || len(calls) == 0 {
							t.Errorf("%d %s, upstream saw %+v", w.Code, w.Body, calls)
						}
					} else if w.Code != 401 || strings.TrimSpace(w.Body.String()) != accountDeactivated || len(calls) != 0 {
						t.Errorf("%d %s, upstream saw %+v", w.Code, w.Body, calls)
					}
				})
			}
		})
	}
}

// A service that can't be resolved from the cache would be asked for its DID
// document, which is a request to the same host.
func TestMovedAccountDoesNotResolveServices(t *testing.T) {
	s, account, auth, up := newUpstreamServer(t, nil, answerJSON(`{}`))
	setDeactivated(t, s, account.Did, true)
	directory := &testDirectory{key: newK256Key(t).PublicKey()}
	directory.attach(t, s)
	auth["atproto-proxy"] = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa#service"
	w := serve(s, "GET", "/xrpc/app.bsky.feed.searchPosts?q=test", "", auth)
	if w.Code != 401 || strings.TrimSpace(w.Body.String()) != accountDeactivated || len(up.take()) != 0 {
		t.Errorf("%d %s", w.Code, w.Body)
	}
	if asked := directory.asked.Load(); asked != 1 {
		t.Errorf("%d documents were looked up, not only the account's", asked)
	}
}

// Apps send many requests at once. The directory is to be asked once for them.
func TestMovedAccountIsLookedUpOnce(t *testing.T) {
	s, account, auth, up := newUpstreamServer(t, nil, answerJSON(`{}`))
	setDeactivated(t, s, account.Did, true)
	directory := &testDirectory{key: newK256Key(t).PublicKey()}
	directory.attach(t, s)
	var wg sync.WaitGroup
	for range 40 {
		wg.Go(func() {
			if w := serve(s, "GET", "/xrpc/app.bsky.feed.searchPosts?q=test", "", auth); w.Code != 401 {
				t.Errorf("%d %s", w.Code, w.Body)
			}
		})
	}
	wg.Wait()
	if asked, calls := directory.asked.Load(), up.take(); asked != 1 || len(calls) != 0 {
		t.Errorf("the directory was asked %d times, the AppView %d times", asked, len(calls))
	}
}
