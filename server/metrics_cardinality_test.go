package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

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
// headers, methods and unrouted paths and asserts the request metrics do not
// gain a series for each.
func TestHTTPMetricsBoundedAcrossClients(t *testing.T) {
	reg := prometheus.NewRegistry()
	e := echo.New()
	e.Use(newHTTPMetricsMiddleware("pds.example.com", reg))
	e.GET("/xrpc/_health", func(c echo.Context) error { return c.NoContent(http.StatusOK) })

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
		do("PROPFIND", "pds.example.com", "/xrpc/_health")
	}
	warm()
	before, _ := seriesCount(t, reg, marker, families...)

	const clients = 25
	for i := 0; i < clients; i++ {
		probe := fmt.Sprintf("%s%d", marker, i)
		do(http.MethodGet, probe+".example.net", "/xrpc/_health")
		do(http.MethodGet, "pds.example.com", "/"+probe)
		do(strings.ToUpper(strings.ReplaceAll(probe, "-", "")), "pds.example.com", "/xrpc/_health")
	}
	warm()

	after, leaked := seriesCount(t, reg, marker, families...)
	if leaked {
		t.Errorf("a client-chosen host, path or method appears as a label value")
	}
	if after != before {
		t.Errorf("series after %d probes each of host, path and method = %d, want %d (unchanged)", clients, after, before)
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
