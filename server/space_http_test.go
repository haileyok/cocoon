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
	if err := s.fetchJSON(context.Background(), "http://app.invalid/client.json", new(any)); !errors.Is(err, errCleartextURL) {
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
