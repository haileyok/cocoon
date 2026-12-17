package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/haileyok/cocoon/models"
)

// Space requests go to endpoints DID documents name, so by default they must
// not reach loopback or private addresses.
func TestSpaceClientRefusesPrivateAddresses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	s := newTestServer(t)
	resp, err := s.spaceClient().Get(srv.URL)
	if err == nil {
		resp.Body.Close()
		t.Fatal("space client reached a loopback address")
	}
}

// Space requests hold bearer tokens, so the default clients send none over
// cleartext http. The .invalid names never resolve: without the check the
// requests fail too, but with a lookup error.
func TestSpaceClientsRefuseCleartext(t *testing.T) {
	s := newTestServer(t)
	if _, err := s.spaceClient().Get("http://pds.invalid/"); !errors.Is(err, errCleartextURL) {
		t.Errorf("space client: want %v, got %v", errCleartextURL, err)
	}
	if _, err := s.fetchClientMetadata(context.Background(), "http://app.invalid/client.json"); !errors.Is(err, errCleartextURL) {
		t.Errorf("client metadata: want %v, got %v", errCleartextURL, err)
	}
}

// httpsNet stands in for the https hosts of a test: a request for https://x is
// sent to x's address in the map, over http. The requests it saw are recorded.
type httpsNet struct {
	hosts map[string]string
	mu    sync.Mutex
	sent  []string
}

func (n *httpsNet) RoundTrip(r *http.Request) (*http.Response, error) {
	n.mu.Lock()
	n.sent = append(n.sent, r.URL.String())
	n.mu.Unlock()
	base, err := url.Parse(n.hosts[r.URL.Host])
	if err != nil || base.Host == "" {
		return nil, errors.New("no such host " + r.URL.Host)
	}
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host, r.Host = base.Scheme, base.Host, base.Host
	return http.DefaultTransport.RoundTrip(r)
}

func (n *httpsNet) requests() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.sent...)
}

func TestSpaceEndpointsOverCleartext(t *testing.T) {
	n := newSpaceNet(t)
	pds := n.newPDS()
	alice := pds.createActor("alice")
	wire := &httpsNet{}
	pds.s.spaceHTTP = httpsOnlyClient(&http.Client{Transport: wire, Timeout: 5 * time.Second})

	// A space authority on an http:// PDS: the write lands, and its
	// notification waits for the endpoint to become usable.
	host := n.newMockService("atproto_pds", nil)
	sp := "at:space/" + host.did + "/" + testSpaceType + "/s"
	mustOK(t, doWrite(alice, sp, writeOpts{rkey: "a"}))
	var queued []models.SpaceNotificationRetry
	if err := pds.s.db.Client().Find(&queued).Error; err != nil {
		t.Fatal(err)
	}
	if len(queued) != 1 {
		t.Errorf("want the notification queued for retry, got %v", queued)
	}

	// A managing app on http:// is an app that does not answer.
	app := n.newMockService("app", func(*http.Request, mockCall) (int, any) { return 200, map[string]any{"read": true, "write": true} })
	managed := createSpace(t, alice, spaceOpts{skey: "managed", policy: managedPolicy(app.serviceRef(), nil)})
	bob := pds.createActor("bob")
	expectErr(t, exchange(t, pds, managed, delegationTokenFor(t, bob, managed), newP256Key(t), ""), 502, "UpstreamFailure")

	// A syncer can't register an http:// endpoint.
	syncer := newNotifSyncer(n)
	own := createSpace(t, alice, spaceOpts{skey: "own"})
	expectErr(t, exchangeWith(t, pds, own, delegationTokenFor(t, alice, own), newP256Key(t), "", syncer.reg("")), 400, "RegistrationNotConfirmed")

	if sent := wire.requests(); len(sent) != 0 {
		t.Errorf("sent over http: %v", sent)
	}
}

// The reference serves and calls XRPC methods at the root of an endpoint's
// origin, whatever else the endpoint holds.
func TestSpaceEndpointIsItsOrigin(t *testing.T) {
	n := newSpaceNet(t)
	pds := n.newPDS()
	alice, bob := pds.createActor("alice"), pds.createActor("bob")
	own := createSpace(t, alice, spaceOpts{skey: "own"})
	for _, suffix := range []string{"", "/", "/base", "/base/", "?x=1", "#frag", "/base?x=1#frag"} {
		t.Run("endpoint"+suffix, func(t *testing.T) {
			syncer := newNotifSyncer(n)
			reg := syncer.reg("")
			reg.endpoint = syncer.url + suffix
			mustOK(t, exchangeWith(t, pds, own, delegationTokenFor(t, alice, own), newP256Key(t), "", reg))
			mustOK(t, doWrite(alice, own, writeOpts{}))
			n.waitSpaceJobs()
			if u := syncer.updates(); len(u) != 1 {
				t.Errorf("the syncer got %d updates, want 1", len(u))
			}

			app := n.newMockService("app", func(*http.Request, mockCall) (int, any) { return 200, map[string]any{"read": true, "write": true} })
			doc := *n.dir.get(app.did)
			doc.Service = append(doc.Service[:0:0], doc.Service...)
			doc.Service[0].ServiceEndpoint = app.url + suffix
			n.dir.put(&doc)
			managed := createSpace(t, alice, spaceOpts{skey: nextTID(""), policy: managedPolicy(app.serviceRef(), nil)})
			mustOK(t, exchange(t, pds, managed, delegationTokenFor(t, bob, managed), newP256Key(t), ""))
			if calls := app.callsTo(lxmCheckAccess); len(calls) != 1 || calls[0].body["repo"] != bob.did {
				t.Errorf("checkAccess calls: %v", calls)
			}
		})
	}
	for _, bad := range []string{"", "urn:x:y", "//syncer.example"} {
		if u, err := xrpcURL(bad, "a.b.c"); err == nil {
			t.Errorf("xrpcURL(%q) = %q, want an error", bad, u)
		}
	}
	// An origin has no user name or password.
	if u, err := xrpcURL("https://user:pass@syncer.example/base", "a.b.c"); err != nil || u != "https://syncer.example/xrpc/a.b.c" {
		t.Errorf("xrpcURL with a password = %q, %v", u, err)
	}
}
