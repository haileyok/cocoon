package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/haileyok/cocoon/identity"
	"github.com/labstack/echo/v4"
	"github.com/prometheus/client_golang/prometheus"
)

// seriesCount returns how many series the named metric families hold in g, and
// whether any label value contains marker.
func seriesCount(t *testing.T, g prometheus.Gatherer, marker string, names ...string) (int, bool) {
	t.Helper()
	mfs, err := g.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	n, leaked := 0, false
	for _, mf := range mfs {
		if !want[mf.GetName()] {
			continue
		}
		for _, m := range mf.GetMetric() {
			n++
			for _, lp := range m.GetLabel() {
				if strings.Contains(lp.GetValue(), marker) {
					leaked = true
				}
			}
		}
	}
	return n, leaked
}

// TestSubscribeReposMetricsBoundedAcrossClients connects many subscribeRepos
// clients, each with its own User-Agent, and asserts the relay and event
// metrics do not gain series per client. Anyone can open this stream, and the
// series used to be labeled by address and User-Agent and never deleted, so
// every new User-Agent grew memory and /metrics for good.
func TestSubscribeReposMetricsBoundedAcrossClients(t *testing.T) {
	s := newSubscribeTestServer(t)
	dial := serveSubscribeRepos(t, s)

	families := []string{
		"cocoon_relays_connected",
		"cocoon_relay_sends",
		"cocoon_events_enqueued_for_broadcast_total",
		"cocoon_events_broadcast_total",
	}
	const marker = "cardinality-probe-"

	// Warm up once so the fixed series exist before the baseline.
	c := dial("warmup")
	awaitFirstEvent(t, s, c)
	_ = c.Close()
	waitHandlersGone(t)
	before, _ := seriesCount(t, prometheus.DefaultGatherer, marker, families...)

	const clients = 25
	for i := 0; i < clients; i++ {
		c := dial(fmt.Sprintf("%s%d-%s", marker, i, strings.Repeat("x", 512)))
		awaitFirstEvent(t, s, c)
		_ = c.Close()
	}
	waitHandlersGone(t)

	after, leaked := seriesCount(t, prometheus.DefaultGatherer, marker, families...)
	if leaked {
		t.Errorf("a client User-Agent appears as a label value")
	}
	if after != before {
		t.Errorf("series after %d clients with unique User-Agents = %d, want %d (unchanged)", clients, after, before)
	}
}

func waitHandlersGone(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for handlerGoroutines() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d subscribeRepos handlers never unwound", handlerGoroutines())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestHTTPMetricsBoundedAcrossClients sends requests with client-chosen Host
// headers, methods, unrouted paths, wildcard-route paths and route parameters,
// and asserts the request metrics do not gain a series for each.
func TestHTTPMetricsBoundedAcrossClients(t *testing.T) {
	reg := prometheus.NewRegistry()
	e := echo.New()
	e.Use(newHTTPMetricsMiddleware("pds.example.com", reg))
	ok := func(c echo.Context) error { return c.NoContent(http.StatusOK) }
	e.GET("/xrpc/_health", ok)
	// Shaped like the proxy's catch-all and a parameterized route: the url
	// label must be the route template, never the matched path.
	e.Any("/xrpc/*", ok)
	e.GET("/u/:handle", ok)

	families := []string{
		"cocoon_requests_total",
		"cocoon_request_duration_seconds",
		"cocoon_request_size_bytes",
		"cocoon_response_size_bytes",
	}
	const marker = "cardinality-probe-"
	do := func(method, host, path string) {
		req := httptest.NewRequest(method, path, nil)
		req.Host = host
		e.ServeHTTP(httptest.NewRecorder(), req)
	}

	// The same request shapes as the probes below, with fixed values, so
	// that every label combination the probes can produce already exists.
	warm := func() {
		do(http.MethodGet, "pds.example.com", "/xrpc/_health")
		do(http.MethodGet, "PDS.example.com:443", "/xrpc/_health")
		do(http.MethodGet, "elsewhere.test", "/xrpc/_health")
		do(http.MethodGet, "pds.example.com", "/nope")
		do("PROPFIND", "pds.example.com", "/xrpc/_health") // e.Any routes it
		do("BREW", "pds.example.com", "/xrpc/_health")     // a 405
		do(http.MethodGet, "pds.example.com", "/xrpc/com.example.warm")
		do(http.MethodGet, "pds.example.com", "/u/warm")
	}
	warm()
	before, _ := seriesCount(t, reg, marker, families...)

	const clients = 25
	for i := 0; i < clients; i++ {
		probe := fmt.Sprintf("%s%d", marker, i)
		do(http.MethodGet, probe+".example.net", "/xrpc/_health")
		do(http.MethodGet, "pds.example.com", "/"+probe)
		do(strings.ToUpper(strings.ReplaceAll(probe, "-", "")), "pds.example.com", "/xrpc/_health")
		do(http.MethodGet, "pds.example.com", "/xrpc/com.example."+probe)
		do(http.MethodGet, "pds.example.com", "/u/"+probe)
	}
	warm()

	after, leaked := seriesCount(t, reg, marker, families...)
	if leaked {
		t.Errorf("a client-chosen host, path, method or route parameter appears as a label value")
	}
	if after != before {
		t.Errorf("series after %d probes each of host, path, method, NSID and route parameter = %d, want %d (unchanged)", clients, after, before)
	}
}

func TestHTTPMetricsHostLabel(t *testing.T) {
	for _, tc := range []struct{ host, want string }{
		{"pds.example.com", "pds.example.com"},
		{"PDS.Example.com:8443", "pds.example.com"},
		{"alice.pds.example.com", otherLabel},
		{"evil.test", otherLabel},
		{"", otherLabel},
	} {
		if got := httpMetricsHost("pds.example.com", tc.host); got != tc.want {
			t.Errorf("httpMetricsHost(%q) = %q, want %q", tc.host, got, tc.want)
		}
	}
	if got := httpMetricsHost("", ""); got != otherLabel {
		t.Errorf("httpMetricsHost with no hostname = %q, want %q", got, otherLabel)
	}
}

func TestHTTPMetricsStatus(t *testing.T) {
	for _, tc := range []struct{ in, want int }{
		{200, 200}, {404, 404}, {418, 418}, {503, 503},
		{299, 200}, {599, 500}, {777, 700}, {999, 900}, {0, 0}, {1000, 0},
	} {
		if got := httpMetricsStatus(tc.in); got != tc.want {
			t.Errorf("httpMetricsStatus(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

// codeLabels returns every value of the code label on cocoon_requests_total.
func codeLabels(t *testing.T, g prometheus.Gatherer) map[string]bool {
	t.Helper()
	mfs, err := g.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	codes := map[string]bool{}
	for _, mf := range mfs {
		if mf.GetName() != "cocoon_requests_total" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, lp := range m.GetLabel() {
				if lp.GetName() == "code" {
					codes[lp.GetValue()] = true
				}
			}
		}
	}
	return codes
}

// TestHTTPMetricsProxiedStatusBounded proxies requests through the real
// service proxy to an upstream that answers with unnamed status codes. The
// proxy passes those codes on to the client, but the code label must collapse
// them to their class.
func TestHTTPMetricsProxiedStatusBounded(t *testing.T) {
	var status atomic.Int64
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(int(status.Load()))
		_, _ = io.WriteString(w, "{}")
	}))
	t.Cleanup(upstream.Close)

	s := newTestServer(t)
	s.proxyHTTPClient = proxyTestHTTPClient(t, upstream)
	account := s.createTestAccount(t, "status-metrics.pds.test")
	cache := identity.NewMemCache(10)
	if err := cache.PutDoc("did:web:appview.test", &identity.DidDoc{
		Id: "did:web:appview.test", Service: []identity.DidDocService{{Id: "#view", ServiceEndpoint: "https://203.0.113.10"}},
	}); err != nil {
		t.Fatal(err)
	}
	s.passport = identity.NewPassport(upstream.Client(), cache)
	s.config.FallbackProxy = "did:web:appview.test#view"
	reg := prometheus.NewRegistry()
	s.echo = echo.New()
	s.echo.Validator = newTestValidator()
	s.echo.Use(newHTTPMetricsMiddleware(s.config.Hostname, reg))
	s.addRoutes()

	repo, err := s.getRepoActorByDid(context.Background(), account.Did)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.createSession(context.Background(), &repo.Repo)
	if err != nil {
		t.Fatal(err)
	}
	proxy := func(code int) {
		t.Helper()
		status.Store(int64(code))
		req := httptest.NewRequest(http.MethodGet, "/xrpc/app.bsky.feed.getTimeline", nil)
		req.Header.Set("Authorization", "Bearer "+session.AccessToken)
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, req)
		if w.Code != code {
			t.Fatalf("proxied status = %d, want %d (upstream not reached?); body %s", w.Code, code, w.Body.String())
		}
	}

	proxy(http.StatusOK)
	proxy(799) // the 7xx class
	before := codeLabels(t, reg)
	for _, code := range []int{777, 701, 742, 750, 798} {
		proxy(code)
	}
	after := codeLabels(t, reg)
	if len(after) != len(before) {
		t.Errorf("code label values after unnamed upstream statuses = %v, want %v", after, before)
	}
	if after["777"] {
		t.Errorf("upstream status 777 became its own code label")
	}
}

// TestNewUsesBoundedHTTPMetrics checks the middleware New installs, not just
// newHTTPMetricsMiddleware: probe Host headers sent to a server built by New
// must not show up as label values.
func TestNewUsesBoundedHTTPMetrics(t *testing.T) {
	s := newServerFromArgs(t, "dev")
	// newServerFromArgs gives New a fresh default registry for this test.
	g, ok := prometheus.DefaultRegisterer.(prometheus.Gatherer)
	if !ok {
		t.Fatalf("default registerer %T is not a gatherer", prometheus.DefaultRegisterer)
	}
	const marker = "cardinality-probe-"
	for i := 0; i < 5; i++ {
		req := httptest.NewRequest(http.MethodGet, "/xrpc/_health", nil)
		req.Host = fmt.Sprintf("%s%d.example.net", marker, i)
		s.echo.ServeHTTP(httptest.NewRecorder(), req)
	}
	n, leaked := seriesCount(t, g, marker, "cocoon_requests_total")
	if n == 0 {
		t.Fatalf("New registered no cocoon_requests_total series; harness broken")
	}
	if leaked {
		t.Errorf("a probe Host header appears as a label value on cocoon_requests_total")
	}
}
