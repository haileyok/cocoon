package outbound

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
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

	"github.com/bluesky-social/gttp"
	"github.com/haileyok/cocoon/metrics"
	"github.com/hashicorp/go-retryablehttp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
)

// requests reads cocoon_outbound_requests_total for one series.
func requests(service, host, method, result string) float64 {
	return testutil.ToFloat64(metrics.OutboundRequests.WithLabelValues(service, host, method, result))
}

// observations reads the sample count of cocoon_outbound_request_duration_seconds
// for one series.
func observations(t *testing.T, service, host, result string) uint64 {
	t.Helper()
	var m dto.Metric
	h := metrics.OutboundRequestDuration.WithLabelValues(service, host, result).(prometheus.Histogram)
	if err := h.Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetHistogram().GetSampleCount()
}

// delta runs fn and reports how much the requests series moved.
func delta(service, host, method, result string, fn func()) float64 {
	before := requests(service, host, method, result)
	fn()
	return requests(service, host, method, result) - before
}

func hostOf(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}

func get(t *testing.T, c *http.Client, target string) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if resp != nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	return resp, err
}

func TestTransportRecordsSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	host := hostOf(t, srv.URL)

	c := WrapClient(&http.Client{}, "test_success", TrustHosts(srv.URL))
	obsBefore := observations(t, "test_success", host, "2xx")
	if d := delta("test_success", host, "GET", "2xx", func() {
		if _, err := get(t, c, srv.URL+"/xrpc/foo"); err != nil {
			t.Fatal(err)
		}
	}); d != 1 {
		t.Fatalf("2xx counter moved by %v, want 1", d)
	}
	if got := observations(t, "test_success", host, "2xx") - obsBefore; got != 1 {
		t.Fatalf("duration observations moved by %d, want 1", got)
	}
}

func TestTransportRecords5xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(srv.Close)
	host := hostOf(t, srv.URL)

	c := WrapClient(&http.Client{}, "test_5xx", TrustHosts(srv.URL))
	if d := delta("test_5xx", host, "GET", "5xx", func() {
		if _, err := get(t, c, srv.URL); err != nil {
			t.Fatal(err)
		}
	}); d != 1 {
		t.Fatalf("5xx counter moved by %v, want 1", d)
	}
}

func TestTransportRecords429Separately(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)
	host := hostOf(t, srv.URL)

	c := WrapClient(&http.Client{}, "test_429", TrustHosts(srv.URL))
	before4xx := requests("test_429", host, "GET", "4xx")
	if d := delta("test_429", host, "GET", "429", func() {
		if _, err := get(t, c, srv.URL); err != nil {
			t.Fatal(err)
		}
	}); d != 1 {
		t.Fatalf("429 counter moved by %v, want 1", d)
	}
	if requests("test_429", host, "GET", "4xx") != before4xx {
		t.Fatal("a 429 was also counted as 4xx")
	}
}

func TestTransportRecordsConnRefused(t *testing.T) {
	// A port that was just released refuses connections.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target := "http://" + ln.Addr().String()
	ln.Close()

	c := WrapClient(&http.Client{}, "test_refused", TrustHosts(target))
	if d := delta("test_refused", ln.Addr().String(), "GET", "conn_refused", func() {
		if _, err := get(t, c, target); err == nil {
			t.Fatal("expected a dial error")
		}
	}); d != 1 {
		t.Fatalf("conn_refused counter moved by %v, want 1", d)
	}
}

// blackholeDial never connects, like a SYN that is silently dropped.
func blackholeDial(ctx context.Context, network, addr string) (net.Conn, error) {
	<-ctx.Done()
	return nil, &net.OpError{Op: "dial", Net: network, Err: ctx.Err()}
}

func TestTransportRecordsDialTimeout(t *testing.T) {
	const target = "http://relay.test"
	base := &http.Transport{DialContext: blackholeDial}
	c := &http.Client{Transport: NewTransport(base, "test_dial_timeout", TrustHosts(target)), Timeout: 100 * time.Millisecond}
	if d := delta("test_dial_timeout", "relay.test", "GET", "dial_timeout", func() {
		if _, err := get(t, c, target); err == nil {
			t.Fatal("expected a timeout")
		}
	}); d != 1 {
		t.Fatalf("dial_timeout counter moved by %v, want 1", d)
	}
}

func TestTransportRecordsRealDialerTimeout(t *testing.T) {
	// The dialer's own timeout (not the request deadline) firing.
	const target = "http://relay.test"
	base := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		<-ctx.Done()
		return nil, &net.OpError{Op: "dial", Net: network, Err: timeoutErr{}}
	}}
	c := &http.Client{Transport: NewTransport(base, "test_dialer_timeout", TrustHosts(target))}
	if d := delta("test_dialer_timeout", "relay.test", "GET", "dial_timeout", func() {
		if _, err := get(t, c, target); err == nil {
			t.Fatal("expected a timeout")
		}
	}); d != 1 {
		t.Fatalf("dial_timeout counter moved by %v, want 1", d)
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// silentListener accepts TCP (the kernel completes the handshake) but never
// says anything, so TLS handshakes and HTTP responses both stall.
func silentListener(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		var conns []net.Conn
		defer func() {
			for _, c := range conns {
				c.Close()
			}
		}()
		for {
			c, err := ln.Accept()
			if err != nil {
				<-done
				return
			}
			conns = append(conns, c)
		}
	}()
	t.Cleanup(func() { ln.Close(); close(done) })
	return ln
}

func TestTransportRecordsTLSHandshakeTimeout(t *testing.T) {
	ln := silentListener(t)
	target := "https://" + ln.Addr().String()
	base := &http.Transport{TLSHandshakeTimeout: 100 * time.Millisecond}
	c := &http.Client{Transport: NewTransport(base, "test_tls_timeout", TrustHosts(target))}
	if d := delta("test_tls_timeout", ln.Addr().String(), "GET", "tls_timeout", func() {
		if _, err := get(t, c, target); err == nil {
			t.Fatal("expected a TLS handshake timeout")
		}
	}); d != 1 {
		t.Fatalf("tls_timeout counter moved by %v, want 1", d)
	}
}

func TestTransportRecordsResponseTimeout(t *testing.T) {
	ln := silentListener(t)
	target := "http://" + ln.Addr().String()
	c := &http.Client{
		Transport: NewTransport(&http.Transport{}, "test_timeout", TrustHosts(target)),
		Timeout:   100 * time.Millisecond,
	}
	if d := delta("test_timeout", ln.Addr().String(), "GET", "timeout", func() {
		if _, err := get(t, c, target); err == nil {
			t.Fatal("expected a timeout")
		}
	}); d != 1 {
		t.Fatalf("timeout counter moved by %v, want 1", d)
	}
}

func TestTransportRecordsTLSError(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	// A client that does not trust the test certificate.
	c := WrapClient(&http.Client{Transport: &http.Transport{}}, "test_tls", TrustHosts(srv.URL))
	if d := delta("test_tls", hostOf(t, srv.URL), "GET", "tls", func() {
		if _, err := get(t, c, srv.URL); err == nil {
			t.Fatal("expected a certificate error")
		}
	}); d != 1 {
		t.Fatalf("tls counter moved by %v, want 1", d)
	}
}

func TestTransportRecordsCanceled(t *testing.T) {
	base := &http.Transport{DialContext: blackholeDial}
	c := WrapClient(&http.Client{Transport: base}, "test_canceled", TrustHosts("http://relay.test"))
	if d := delta("test_canceled", "relay.test", "GET", "canceled", func() {
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(20*time.Millisecond, cancel)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://relay.test", nil)
		if _, err := c.Do(req); err == nil {
			t.Fatal("expected cancellation")
		}
	}); d != 1 {
		t.Fatalf("canceled counter moved by %v, want 1", d)
	}
}

func TestRobustClientCountsEveryAttempt(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(srv.Close)

	c := NewRobustClient("test_robust", TrustHosts(srv.URL))
	rt, ok := c.Transport.(*retryablehttp.RoundTripper)
	if !ok {
		t.Fatalf("robust client transport is %T, want *retryablehttp.RoundTripper", c.Transport)
	}
	rt.Client.RetryWaitMin = time.Millisecond
	rt.Client.RetryWaitMax = time.Millisecond

	host := hostOf(t, srv.URL)
	d := delta("test_robust", host, "POST", "5xx", func() {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+"/xrpc/com.atproto.sync.requestCrawl", nil)
		if _, err := c.Do(req); err == nil {
			t.Fatal("expected retries to be exhausted")
		}
	})
	if hits.Load() != 4 {
		t.Fatalf("server saw %d attempts, want 4 (1 + 3 retries)", hits.Load())
	}
	if d != 4 {
		t.Fatalf("5xx counter moved by %v, want 4: every retry must count", d)
	}
}

func TestRobustClientCountsEveryDialFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	target := "http://" + ln.Addr().String()
	ln.Close()

	c := NewRobustClient("test_robust_dial", TrustHosts(target))
	rt := c.Transport.(*retryablehttp.RoundTripper)
	rt.Client.RetryWaitMin = time.Millisecond
	rt.Client.RetryWaitMax = time.Millisecond
	if d := delta("test_robust_dial", ln.Addr().String(), "GET", "conn_refused", func() {
		if _, err := get(t, c, target); err == nil {
			t.Fatal("expected a dial error")
		}
	}); d != 4 {
		t.Fatalf("conn_refused counter moved by %v, want 4", d)
	}
}

func TestUntrustedHostCollapsesToOther(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	host := hostOf(t, srv.URL)

	c := WrapClient(&http.Client{}, "test_untrusted", TrustHosts("https://plc.directory"))
	if d := delta("test_untrusted", OtherHost, "GET", "2xx", func() {
		if _, err := get(t, c, srv.URL); err != nil {
			t.Fatal(err)
		}
	}); d != 1 {
		t.Fatalf("other-host counter moved by %v, want 1", d)
	}
	if got := requests("test_untrusted", host, "GET", "2xx"); got != 0 {
		t.Fatalf("untrusted host %q got its own series (%v)", host, got)
	}

	// No trusted hosts at all: everything is "other".
	c = WrapClient(&http.Client{}, "test_untrusted_none")
	if d := delta("test_untrusted_none", OtherHost, "GET", "2xx", func() {
		if _, err := get(t, c, srv.URL); err != nil {
			t.Fatal(err)
		}
	}); d != 1 {
		t.Fatalf("other-host counter moved by %v, want 1", d)
	}
}

func TestTrustedHostMatchingIgnoresCaseAndDefaultPort(t *testing.T) {
	tr := NewTransport(http.DefaultTransport, "x", TrustHosts("https://PLC.directory/", "bsky.network", "http://localhost:2582")).(*Transport)
	for raw, want := range map[string]string{
		"https://plc.directory/did:plc:abc":     "plc.directory",
		"https://plc.directory:443/did:plc:abc": "plc.directory",
		"https://bsky.network/xrpc/x":           "bsky.network",
		"http://localhost:2582/x":               "localhost:2582",
		"http://localhost:2583/x":               OtherHost,
		"https://evil.plc.directory/x":          OtherHost,
		"https://attacker.example/x":            OtherHost,
	} {
		u, _ := url.Parse(raw)
		if got := tr.hostLabel(context.Background(), u); got != want {
			t.Errorf("hostLabel(%s) = %q, want %q", raw, got, want)
		}
	}
}

func TestTrustAllHosts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	c := WrapClient(&http.Client{}, "test_trust_all", TrustAllHosts())
	if d := delta("test_trust_all", hostOf(t, srv.URL), "GET", "2xx", func() {
		if _, err := get(t, c, srv.URL); err != nil {
			t.Fatal(err)
		}
	}); d != 1 {
		t.Fatalf("counter moved by %v, want 1", d)
	}
}

func TestContextLabelsOverrideServiceAndTrustOneHost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	host := hostOf(t, srv.URL)
	c := WrapClient(&http.Client{}, "test_ctx_default")

	d := delta("test_ctx_override", host, "GET", "2xx", func() {
		req, _ := http.NewRequestWithContext(WithLabels(t.Context(), "test_ctx_override", srv.URL), http.MethodGet, srv.URL, nil)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	})
	if d != 1 {
		t.Fatalf("override counter moved by %v, want 1", d)
	}

	// A host trusted for one request does not leak into the next.
	if d := delta("test_ctx_default", OtherHost, "GET", "2xx", func() {
		if _, err := get(t, c, srv.URL); err != nil {
			t.Fatal(err)
		}
	}); d != 1 {
		t.Fatalf("default counter moved by %v, want 1", d)
	}
}

func TestRedirectHopsAreSeparateAttemptsAndKeepHostPolicy(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(other.Close)
	trusted := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	t.Cleanup(trusted.Close)

	c := WrapClient(&http.Client{}, "test_redirect", TrustHosts(trusted.URL))
	before3xx := requests("test_redirect", hostOf(t, trusted.URL), "GET", "3xx")
	if d := delta("test_redirect", OtherHost, "GET", "2xx", func() {
		if _, err := get(t, c, trusted.URL); err != nil {
			t.Fatal(err)
		}
	}); d != 1 {
		t.Fatalf("redirect target counted %v times as other, want 1", d)
	}
	if got := requests("test_redirect", hostOf(t, trusted.URL), "GET", "3xx") - before3xx; got != 1 {
		t.Fatalf("redirect hop counted %v times, want 1", got)
	}
}

func TestMethodLabelIsBounded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	t.Cleanup(srv.Close)
	c := WrapClient(&http.Client{}, "test_method")
	if d := delta("test_method", OtherHost, "OTHER", "2xx", func() {
		req, _ := http.NewRequestWithContext(t.Context(), "BREW", srv.URL, nil)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}); d != 1 {
		t.Fatalf("OTHER method counter moved by %v, want 1", d)
	}
}

func TestWrapClientDoesNotMutateOriginal(t *testing.T) {
	orig := &http.Client{}
	wrapped := WrapClient(orig, "test_copy")
	if orig.Transport != nil {
		t.Fatal("WrapClient changed the original client's transport")
	}
	if wrapped == orig {
		t.Fatal("WrapClient returned the original client")
	}
	if WrapClient(http.DefaultClient, "test_copy") == http.DefaultClient || http.DefaultClient.Transport != nil {
		t.Fatal("WrapClient mutated http.DefaultClient")
	}
}

type fakeDoer struct{ status int }

func (d fakeDoer) Do(req *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: d.status, Body: http.NoBody, Request: req}, nil
}

func TestWrapDoer(t *testing.T) {
	d := WrapDoer(fakeDoer{status: 500}, "test_doer", TrustAllHosts())
	if delta := delta("test_doer", "bucket.s3.example.com", "PUT", "5xx", func() {
		req, _ := http.NewRequest(http.MethodPut, "https://bucket.s3.example.com/key", nil)
		if _, err := d.Do(req); err != nil {
			t.Fatal(err)
		}
	}); delta != 1 {
		t.Fatalf("doer counter moved by %v, want 1", delta)
	}
}

func TestErrorResult(t *testing.T) {
	sysErr := func(errno syscall.Errno) error {
		return &url.Error{Op: "Get", URL: "x", Err: &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", errno)}}
	}
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"canceled", fmt.Errorf("wrapped: %w", context.Canceled), "canceled"},
		{"deadline", fmt.Errorf("wrapped: %w", context.DeadlineExceeded), "timeout"},
		{"dns", &url.Error{Err: &net.OpError{Op: "dial", Err: &net.DNSError{Err: "no such host", Name: "x.test", IsNotFound: true}}}, "dns"},
		{"dns_inside_gttp_policy", fmt.Errorf("%w: resolve x: %w", gttp.ErrBlockedByIPPolicy, &net.DNSError{Err: "no such host"}), "dns"},
		{"blocked", fmt.Errorf("%w: 10.0.0.1", gttp.ErrBlockedByIPPolicy), "blocked"},
		{"blocked_in_dial", &net.OpError{Op: "dial", Err: fmt.Errorf("%w: 10.0.0.1:443", gttp.ErrBlockedByIPPolicy)}, "blocked"},
		{"refused", &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}, "conn_refused"},
		{"unreachable", &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH)}, "unreachable"},
		{"net_unreachable", &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ENETUNREACH)}, "unreachable"},
		{"dial_timeout", &net.OpError{Op: "dial", Err: timeoutErr{}}, "dial_timeout"},
		{"reset", sysErr(syscall.ECONNRESET), "conn_reset"},
		{"broken_pipe", sysErr(syscall.EPIPE), "conn_reset"},
		{"eof", &url.Error{Err: io.EOF}, "conn_reset"},
		{"unexpected_eof", fmt.Errorf("x: %w", io.ErrUnexpectedEOF), "conn_reset"},
		{"cert", &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, "tls"},
		{"cert_hostname", x509.HostnameError{Certificate: &x509.Certificate{}, Host: "x"}, "tls"},
		{"tls_record", tls.RecordHeaderError{Msg: "bad"}, "tls"},
		{"tls_alert", tls.AlertError(40), "tls"},
		{"read_timeout", &net.OpError{Op: "read", Err: timeoutErr{}}, "timeout"},
		{"other", errors.New("something else"), "other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ErrorResult(tc.err); got != tc.want {
				t.Fatalf("ErrorResult(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

func TestStatusResult(t *testing.T) {
	for code, want := range map[int]string{
		100: "1xx", 200: "2xx", 204: "2xx", 301: "3xx", 400: "4xx", 404: "4xx",
		429: "429", 500: "5xx", 503: "5xx", 0: "other", 999: "other",
	} {
		if got := StatusResult(code); got != want {
			t.Errorf("StatusResult(%d) = %q, want %q", code, got, want)
		}
	}
}

func TestHostLabel(t *testing.T) {
	for raw, want := range map[string]string{
		"https://bsky.network":       "bsky.network",
		"https://Relay.Example/":     "relay.example",
		"wss://relay.example:443":    "relay.example",
		"http://127.0.0.1:2470":      "127.0.0.1:2470",
		"bsky.network":               "bsky.network",
		"https://plc.directory/path": "plc.directory",
		"":                           OtherHost,
	} {
		if got := HostLabel(raw); got != want {
			t.Errorf("HostLabel(%q) = %q, want %q", raw, got, want)
		}
	}
}
