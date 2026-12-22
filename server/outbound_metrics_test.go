package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/outbound"
	"github.com/haileyok/cocoon/internal/xrpcclient"
	"github.com/haileyok/cocoon/metrics"
	acomatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/labstack/echo/v4"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func crawlCount(relay, result string) float64 {
	return testutil.ToFloat64(metrics.RelayRequestCrawls.WithLabelValues(relay, result))
}

func crawlTriggerCount(trigger, outcome string) float64 {
	return testutil.ToFloat64(metrics.RelayRequestCrawlTriggers.WithLabelValues(trigger, outcome))
}

func outboundCount(service, host, method, result string) float64 {
	return testutil.ToFloat64(metrics.OutboundRequests.WithLabelValues(service, host, method, result))
}

// crawlRelays starts two relays, one accepting requestCrawl and one
// rejecting it, and points s at them.
func crawlRelays(t *testing.T, s *Server) (okHits, badHits *atomic.Int32, okHost, badHost string) {
	t.Helper()
	okHits, badHits = new(atomic.Int32), new(atomic.Int32)
	okRelay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		okHits.Add(1)
		if r.URL.Path != "/xrpc/com.atproto.sync.requestCrawl" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{}`)
	}))
	t.Cleanup(okRelay.Close)
	badRelay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		badHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"error":"InvalidRequest","message":"no"}`)
	}))
	t.Cleanup(badRelay.Close)
	s.config.Relays = []string{okRelay.URL, badRelay.URL}
	return okHits, badHits, outbound.HostLabel(okRelay.URL), outbound.HostLabel(badRelay.URL)
}

func waitForHits(t *testing.T, ok, bad *atomic.Int32, wantOK, wantBad int32) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for ok.Load() < wantOK || bad.Load() < wantBad {
		if time.Now().After(deadline) {
			t.Fatalf("relay hits = %d, %d, want %d, %d", ok.Load(), bad.Load(), wantOK, wantBad)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRequestCrawlMetrics(t *testing.T) {
	s := newTestServer(t)
	okHits, badHits, okHost, badHost := crawlRelays(t, s)

	okBefore, badBefore := crawlCount(okHost, "success"), crawlCount(badHost, "4xx")
	attemptsBefore := outboundCount(outbound.ServiceRelay, okHost, "POST", "2xx")
	badAttemptsBefore := outboundCount(outbound.ServiceRelay, badHost, "POST", "4xx")

	// One relay failing does not stop the others being asked.
	s.requestCrawl(t.Context())
	if okHits.Load() != 1 || badHits.Load() != 1 {
		t.Fatalf("relay hits = %d, %d, want 1, 1", okHits.Load(), badHits.Load())
	}
	if d := crawlCount(okHost, "success") - okBefore; d != 1 {
		t.Errorf("success crawls for %s moved by %v, want 1", okHost, d)
	}
	if d := crawlCount(badHost, "4xx") - badBefore; d != 1 {
		t.Errorf("4xx crawls for %s moved by %v, want 1", badHost, d)
	}
	// Configured relays are trusted hosts in the outbound metrics too.
	if d := outboundCount(outbound.ServiceRelay, okHost, "POST", "2xx") - attemptsBefore; d != 1 {
		t.Errorf("relay outbound attempts for %s moved by %v, want 1", okHost, d)
	}
	if d := outboundCount(outbound.ServiceRelay, badHost, "POST", "4xx") - badAttemptsBefore; d != 1 {
		t.Errorf("relay outbound attempts for %s moved by %v, want 1", badHost, d)
	}
}

// A relay that hangs does not hold up the others.
func TestRequestCrawlHangingRelay(t *testing.T) {
	s := newTestServer(t)
	release := make(chan struct{})
	hung := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(hung.Close)
	t.Cleanup(func() { close(release) })
	okHits, badHits, _, _ := crawlRelays(t, s)
	s.config.Relays = append([]string{hung.URL}, s.config.Relays...)

	go s.requestCrawl(t.Context())
	waitForHits(t, okHits, badHits, 1, 1)
}

// Like the reference PDS, relays are notified at most once every 20 minutes
// however many events are sequenced.
func TestNotifyRelaysThrottle(t *testing.T) {
	s := newTestServer(t)
	okHits, badHits, _, _ := crawlRelays(t, s)

	startupBefore := crawlTriggerCount(crawlTriggerStartup, crawlOutcomeRequested)
	requestedBefore := crawlTriggerCount(crawlTriggerRepoEvent, crawlOutcomeRequested)
	throttledBefore := crawlTriggerCount(crawlTriggerRepoEvent, crawlOutcomeThrottled)

	s.notifyRelays(crawlTriggerStartup)
	waitForHits(t, okHits, badHits, 1, 1)
	for range 5 {
		s.notifyRelays(crawlTriggerRepoEvent)
	}
	// Give a wrongly started round time to arrive.
	time.Sleep(200 * time.Millisecond)
	if okHits.Load() != 1 || badHits.Load() != 1 {
		t.Fatalf("throttled notifications reached the relays: %d, %d", okHits.Load(), badHits.Load())
	}
	if d := crawlTriggerCount(crawlTriggerStartup, crawlOutcomeRequested) - startupBefore; d != 1 {
		t.Errorf("requested startup triggers moved by %v, want 1", d)
	}
	if d := crawlTriggerCount(crawlTriggerRepoEvent, crawlOutcomeThrottled) - throttledBefore; d != 5 {
		t.Errorf("throttled repo-event triggers moved by %v, want 5", d)
	}

	// After the interval the next event notifies again.
	s.requestCrawlMu.Lock()
	s.lastRequestCrawl = time.Now().Add(-requestCrawlInterval - time.Minute)
	s.requestCrawlMu.Unlock()
	s.notifyRelays(crawlTriggerRepoEvent)
	waitForHits(t, okHits, badHits, 2, 2)
	if d := crawlTriggerCount(crawlTriggerRepoEvent, crawlOutcomeRequested) - requestedBefore; d != 1 {
		t.Errorf("requested repo-event triggers moved by %v, want 1", d)
	}
}

func TestPersistRunsAfterPersist(t *testing.T) {
	s := newTestServer(t)
	p, err := NewDbPersister(s.db.Client(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	p.AfterPersist = func() { calls.Add(1) }
	for range 2 {
		if err := p.Persist(t.Context(), &firehose.Event{
			RepoAccount: &acomatproto.SyncSubscribeRepos_Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Active: true},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 2 {
		t.Fatalf("AfterPersist ran %d times, want 2", calls.Load())
	}
}

// Events stored together are one update: AfterPersist runs once per batch,
// after every event in it has been broadcast.
func TestPersistRunsAfterPersistOncePerBatch(t *testing.T) {
	s := newTestServer(t)
	p, err := NewDbPersister(s.db.Client(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var broadcast []string
	p.Broadcast = func(e *firehose.Event) { broadcast = append(broadcast, e.RepoAccount.DID) }
	var calls atomic.Int32
	p.AfterPersist = func() {
		calls.Add(1)
		if len(broadcast) != 2 {
			t.Errorf("AfterPersist ran after %d of 2 broadcasts", len(broadcast))
		}
	}
	events := []*firehose.Event{
		{RepoAccount: &acomatproto.SyncSubscribeRepos_Account{DID: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Active: true}},
		{RepoAccount: &acomatproto.SyncSubscribeRepos_Account{DID: "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", Active: true}},
	}
	if err := p.persistWith(t.Context(), func(*db.DB) error { return nil }, events...); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("AfterPersist ran %d times for one batch, want 1", calls.Load())
	}
	if fmt.Sprint(broadcast) != "[did:plc:aaaaaaaaaaaaaaaaaaaaaaaa did:plc:bbbbbbbbbbbbbbbbbbbbbbbb]" {
		t.Fatalf("broadcast %v, want both events in order", broadcast)
	}
}

func TestRequestCrawlResult(t *testing.T) {
	refused := &url.Error{Op: "Post", URL: "x", Err: &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}}
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"ok", nil, "success"},
		{"bad_request", &xrpcclient.Error{StatusCode: 400}, "4xx"},
		{"rate_limited", &xrpcclient.Error{StatusCode: 429}, "429"},
		{"server_error", &xrpcclient.Error{StatusCode: 502}, "5xx"},
		{"refused", fmt.Errorf("request failed: %w", refused), "conn_refused"},
		{"timeout", fmt.Errorf("request failed: %w", context.DeadlineExceeded), "timeout"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := requestCrawlResult(tc.err); got != tc.want {
				t.Fatalf("requestCrawlResult(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

func TestProxyMetricLabels(t *testing.T) {
	const fallback = "did:web:api.bsky.app#bsky_appview"
	for _, tc := range []struct {
		fallback, svc, wantService string
		wantTrusted                bool
	}{
		{fallback, "did:web:api.bsky.app#bsky_appview", outbound.ServiceAppViewProxy, true},
		{fallback, "did:web:api.bsky.app#bsky_chat", outbound.ServiceChatProxy, true},
		{fallback, "did:web:api.bsky.app#atproto_labeler", outbound.ServiceOtherProxy, true},
		{fallback, "did:web:evil.example#bsky_appview", outbound.ServiceAppViewProxy, false},
		{fallback, "did:plc:abc#bsky_fg", outbound.ServiceOtherProxy, false},
		{"", "did:web:api.bsky.app#bsky_appview", outbound.ServiceAppViewProxy, false},
	} {
		service, trusted := proxyMetricLabels(tc.fallback, tc.svc)
		if service != tc.wantService || trusted != tc.wantTrusted {
			t.Errorf("proxyMetricLabels(%q, %q) = %q, %v; want %q, %v", tc.fallback, tc.svc, service, trusted, tc.wantService, tc.wantTrusted)
		}
	}
}

// TestProxyOutboundMetrics drives real proxied requests: the configured
// fallback service's endpoint is labeled with its host, and a service named
// only by a client's atproto-proxy header collapses to "other".
func TestProxyOutboundMetrics(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/xrpc/com.atproto.repo.getRecord" {
			io.WriteString(w, `{"uri":"at://did:web:owner.test/app.bsky.feed.generator/test","cid":"bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku","value":{"$type":"app.bsky.feed.generator","did":"did:web:generator.test","displayName":"Test","createdAt":"2026-09-09T00:00:00Z"}}`)
			return
		}
		io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(upstream.Close)

	s := newTestServer(t)
	s.proxyHTTPClient = proxyTestHTTPClient(t, upstream)
	account := s.createTestAccount(t, "metrics.pds.test")
	cache := identity.NewMemCache(10)
	for did, endpoint := range map[string]string{
		"did:web:appview.test": "https://203.0.113.10",
		"did:web:evil.test":    "https://203.0.113.11",
	} {
		if err := cache.PutDoc(did, &identity.DidDoc{Id: did, Service: []identity.DidDocService{
			{Id: "#bsky_appview", ServiceEndpoint: endpoint},
			{Id: "#bsky_chat", ServiceEndpoint: endpoint},
		}}); err != nil {
			t.Fatal(err)
		}
	}
	s.passport = identity.NewPassport(upstream.Client(), cache)
	s.config.FallbackProxy = "did:web:appview.test#bsky_appview"
	s.echo = echo.New()
	s.echo.Validator = newTestValidator()
	s.addRoutes()
	frontend := httptest.NewServer(s.echo)
	t.Cleanup(frontend.Close)
	repo, err := s.getRepoActorByDid(context.Background(), account.Did)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.createSession(context.Background(), &repo.Repo)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, path, header, service, host string
		want                              float64
	}{
		{"fallback", "/xrpc/app.bsky.feed.getTimeline", "", outbound.ServiceAppViewProxy, "203.0.113.10", 1},
		{"trusted DID, other service", "/xrpc/chat.bsky.convo.listConvos", "did:web:appview.test#bsky_chat", outbound.ServiceChatProxy, "203.0.113.10", 1},
		{"client-chosen DID", "/xrpc/app.bsky.feed.getTimeline", "did:web:evil.test#bsky_appview", outbound.ServiceAppViewProxy, outbound.OtherHost, 1},
		// getFeed reads the generator record from the AppView, then proxies.
		{"getFeed", "/xrpc/app.bsky.feed.getFeed?" + url.Values{"feed": {"at://did:web:owner.test/app.bsky.feed.generator/test"}}.Encode(), "", outbound.ServiceAppViewProxy, "203.0.113.10", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := outboundCount(tc.service, tc.host, "GET", "2xx")
			req, err := http.NewRequest(http.MethodGet, frontend.URL+tc.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+session.AccessToken)
			if tc.header != "" {
				req.Header.Set("atproto-proxy", tc.header)
			}
			resp, err := frontend.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 200 {
				t.Fatalf("status %d: %s", resp.StatusCode, body)
			}
			if d := outboundCount(tc.service, tc.host, "GET", "2xx") - before; d != tc.want {
				t.Fatalf("%s{host=%s} moved by %v, want %v", tc.service, tc.host, d, tc.want)
			}
		})
	}
	if got := outboundCount(outbound.ServiceAppViewProxy, "203.0.113.11", "GET", "2xx"); got != 0 {
		t.Fatalf("a client-chosen proxy host got its own series (%v)", got)
	}
}

func TestS3RequestsAreCounted(t *testing.T) {
	isolateAWSEnv(t)
	const (
		did  = "did:plc:oisofpd7lj26yvgiivf3lxsi"
		cstr = "bafkreifq2pczayel2ljghsigxe4bbf7vkwucrtcqtjpmr532o7t65ev2wa"
	)
	srv := fakeS3(t, "bucket", map[string]string{"blobs/" + did + "/" + cstr: "flat"})
	s := newTestServer(t)
	s.s3Config = &S3Config{BlobstoreEnabled: true, Endpoint: srv.URL, Region: "us-east-1", Bucket: "bucket", AccessKey: "k", SecretKey: "s"}

	host := outbound.HostLabel(srv.URL)
	before := outboundCount(outbound.ServiceS3, host, "GET", "2xx")
	body, err := s.getS3Blob(t.Context(), did, cidutil.KeyOf(mustCid(t, cstr)))
	if err != nil {
		t.Fatal(err)
	}
	body.Close()
	if d := outboundCount(outbound.ServiceS3, host, "GET", "2xx") - before; d != 1 {
		t.Fatalf("s3 GET 2xx moved by %v, want 1", d)
	}
}

func TestSpaceClientIsInstrumented(t *testing.T) {
	s := newTestServer(t)
	if _, ok := s.spaceClient().Transport.(*outbound.Transport); !ok {
		t.Fatalf("space client transport is %T, want *outbound.Transport", s.spaceClient().Transport)
	}
}
