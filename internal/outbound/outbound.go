// Package outbound instruments the HTTP requests cocoon makes to other
// services (relays, the PLC directory, the AppView it proxies to, identity
// lookups, OAuth client metadata, S3, ...).
//
// Every attempt that reaches the wrapped transport is recorded in
// cocoon_outbound_requests_total and cocoon_outbound_request_duration_seconds.
// Wrap the innermost transport you can reach, so that retries made by a
// retrying client (NewRobustClient) and redirect hops are counted one by one.
//
// Label cardinality is bounded:
//
//   - service is a fixed name chosen by the caller (one of the Service*
//     constants).
//   - host is the request's host only when it was trusted for that transport
//     (TrustHosts, normally values from cocoon's configuration) or for that
//     request (WithLabels). Anything else is OtherHost. Many outbound hosts
//     come from DID documents, handles and OAuth client IDs, which anyone can
//     choose, so they must never become label values.
//   - method is one of the standard HTTP methods, or OTHER.
//   - result is a status class, 429, or one of the Result* error kinds.
package outbound

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/bluesky-social/gttp"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/metrics"
	"github.com/hashicorp/go-retryablehttp"
)

// Service label values.
const (
	ServiceRelay               = "relay"
	ServicePLC                 = "plc"
	ServiceIdentity            = "identity"
	ServiceLexicon             = "lexicon"
	ServiceOAuthClientMetadata = "oauth_client_metadata"
	ServiceAppViewProxy        = "appview_proxy"
	ServiceChatProxy           = "chat_proxy"
	ServiceOtherProxy          = "other_proxy"
	ServiceSpace               = "space"
	ServiceSpaceClientMetadata = "space_client_metadata"
	ServiceS3                  = "s3"
	ServiceYubiCloud           = "yubicloud"
)

// OtherHost is the host label for every host that was not trusted.
const OtherHost = "other"

// Result label values for requests that failed without a response.
const (
	ResultCanceled    = "canceled"     // the caller's context was canceled
	ResultTimeout     = "timeout"      // timed out after a connection was established
	ResultDialTimeout = "dial_timeout" // timed out before a connection was established
	ResultConnRefused = "conn_refused" // ECONNREFUSED
	ResultConnReset   = "conn_reset"   // ECONNRESET, EPIPE, or EOF before a response
	ResultUnreachable = "unreachable"  // EHOSTUNREACH / ENETUNREACH
	ResultTLS         = "tls"          // certificate or handshake error
	ResultTLSTimeout  = "tls_timeout"  // TCP connected but the TLS handshake stalled
	ResultDNS         = "dns"          // name resolution failed
	ResultBlocked     = "blocked"      // refused by cocoon's SSRF/IP policy
	ResultOther       = "other"
)

// Option configures a Transport.
type Option func(*Transport)

// TrustHosts allows the hosts of the given URLs (or bare hosts) to appear in
// the host label. Use it only for values from cocoon's configuration.
func TrustHosts(urlsOrHosts ...string) Option {
	return func(t *Transport) {
		for _, raw := range urlsOrHosts {
			if h := HostLabel(raw); h != OtherHost {
				if t.trusted == nil {
					t.trusted = map[string]struct{}{}
				}
				t.trusted[h] = struct{}{}
			}
		}
	}
}

// TrustAllHosts labels every request with its real host. Use it only for
// clients whose every URL is derived from configuration (e.g. the S3 SDK,
// whose hosts come from the configured endpoint, region and bucket).
func TrustAllHosts() Option {
	return func(t *Transport) { t.trustAll = true }
}

// Transport is an http.RoundTripper that records one sample per RoundTrip.
type Transport struct {
	base     http.RoundTripper
	service  string
	trusted  map[string]struct{}
	trustAll bool
}

// NewTransport wraps base (http.DefaultTransport when nil).
func NewTransport(base http.RoundTripper, service string, opts ...Option) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	t := &Transport{base: base, service: service}
	for _, o := range opts {
		o(t)
	}
	return t
}

// WrapClient returns a copy of c whose transport is instrumented. c itself is
// not modified, so it is safe to pass http.DefaultClient.
//
// When c retries internally (NewRobustClient's retryablehttp client or a gttp
// client with retries), WrapClient only sees the logical request; build the
// client with NewRobustClient, or turn off its retries, to count attempts.
func WrapClient(c *http.Client, service string, opts ...Option) *http.Client {
	if c == nil {
		c = http.DefaultClient
	}
	cp := *c
	cp.Transport = NewTransport(c.Transport, service, opts...)
	return &cp
}

// NewRobustClient is httpclient.Robust (retryablehttp, 3 retries,
// 30s timeout) with the transport underneath the retry loop instrumented, so
// that every attempt is counted.
func NewRobustClient(service string, opts ...Option) *http.Client {
	c := httpclient.Robust()
	if rt, ok := c.Transport.(*retryablehttp.RoundTripper); ok && rt.Client != nil && rt.Client.HTTPClient != nil {
		// The retryablehttp client is freshly built and owned by c, so
		// replacing its inner client is not visible to anyone else.
		rt.Client.HTTPClient = WrapClient(rt.Client.HTTPClient, service, opts...)
		return c
	}
	// httpclient.Robust changed how it builds the client; count logical requests rather
	// than nothing. TestRobustClientCountsEveryAttempt catches this.
	return WrapClient(c, service, opts...)
}

// Doer is the client interface used by the AWS SDK (aws.HTTPClient).
type Doer interface {
	Do(*http.Request) (*http.Response, error)
}

type doerTransport struct{ d Doer }

func (d doerTransport) RoundTrip(req *http.Request) (*http.Response, error) { return d.d.Do(req) }

type instrumentedDoer struct{ t http.RoundTripper }

func (d instrumentedDoer) Do(req *http.Request) (*http.Response, error) { return d.t.RoundTrip(req) }

// WrapDoer instruments a Doer. The AWS SDK retries above its HTTP client, so
// each SDK attempt is one sample.
func WrapDoer(d Doer, service string, opts ...Option) Doer {
	return instrumentedDoer{t: NewTransport(doerTransport{d}, service, opts...)}
}

type labelsKey struct{}

type requestLabels struct {
	service string
	trusted string
}

// WithLabels overrides the service label for requests made with ctx and, if
// trustedHost is given, also trusts that one host for them. Use it when one
// shared client talks to several kinds of service (the service proxy).
// Redirect hops to any other host are still labeled OtherHost.
func WithLabels(ctx context.Context, service string, trustedHost ...string) context.Context {
	l := requestLabels{service: service, trusted: OtherHost}
	if len(trustedHost) > 0 {
		l.trusted = HostLabel(trustedHost[0])
	}
	return context.WithValue(ctx, labelsKey{}, l)
}

func (t *Transport) serviceLabel(ctx context.Context) string {
	if l, ok := ctx.Value(labelsKey{}).(requestLabels); ok && l.service != "" {
		return l.service
	}
	return t.service
}

func (t *Transport) hostLabel(ctx context.Context, u *url.URL) string {
	h := urlHost(u)
	if h == "" {
		return OtherHost
	}
	if t.trustAll {
		return h
	}
	if _, ok := t.trusted[h]; ok {
		return h
	}
	if l, ok := ctx.Value(labelsKey{}).(requestLabels); ok && l.trusted == h {
		return h
	}
	return OtherHost
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	ph := &phases{}
	traced := req.WithContext(httptrace.WithClientTrace(req.Context(), ph.trace()))

	start := time.Now()
	resp, err := t.base.RoundTrip(traced)
	elapsed := time.Since(start)

	var result string
	if err != nil {
		cause := err
		if callerErr := callerStopped(req); callerErr != nil {
			cause = callerErr
		}
		result = ph.classify(cause)
	} else {
		result = StatusResult(resp.StatusCode)
	}
	ctx := req.Context()
	service, host := t.serviceLabel(ctx), t.hostLabel(ctx, req.URL)
	metrics.OutboundRequests.WithLabelValues(service, host, methodLabel(req.Method), result).Inc()
	metrics.OutboundRequestDuration.WithLabelValues(service, host, result).Observe(elapsed.Seconds())

	if resp != nil && resp.Request == traced {
		// Hand back the request the caller sent, not our traced copy.
		resp.Request = req
	}
	return resp, err
}

// callerStopped reports whether the caller gave up on req: its deadline
// passed or it was canceled. net/http then often reports only "request
// canceled". http.Client.Timeout closes the deprecated req.Cancel channel for
// transports it does not know (like this one) at the deadline, which can be
// just before the context itself expires, so check the deadline time too.
func callerStopped(req *http.Request) error {
	ctx := req.Context()
	if dl, ok := ctx.Deadline(); ok && !time.Now().Before(dl) {
		return context.DeadlineExceeded
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if req.Cancel != nil {
		select {
		case <-req.Cancel:
			return context.Canceled
		default:
		}
	}
	return nil
}

// phases records how far a request got, to tell a connect timeout apart from a
// timeout waiting for a response. Hooks may run on the transport's dial
// goroutine, hence the atomics.
type phases struct {
	dnsStart, dnsDone atomic.Bool
	tlsStart, tlsDone atomic.Bool
	gotConn           atomic.Bool
}

func (p *phases) trace() *httptrace.ClientTrace {
	return &httptrace.ClientTrace{
		DNSStart:          func(httptrace.DNSStartInfo) { p.dnsStart.Store(true) },
		DNSDone:           func(httptrace.DNSDoneInfo) { p.dnsDone.Store(true) },
		TLSHandshakeStart: func() { p.tlsStart.Store(true) },
		TLSHandshakeDone:  func(tls.ConnectionState, error) { p.tlsDone.Store(true) },
		GotConn:           func(httptrace.GotConnInfo) { p.gotConn.Store(true) },
	}
}

// classify refines a timeout by the phase the request was in when it fired:
// the error alone often only says "context deadline exceeded".
func (p *phases) classify(err error) string {
	kind := ErrorResult(err)
	if kind != ResultTimeout && kind != ResultDialTimeout {
		return kind
	}
	switch {
	case p.gotConn.Load():
		return ResultTimeout
	case p.tlsStart.Load() && !p.tlsDone.Load():
		return ResultTLSTimeout
	case p.dnsStart.Load() && !p.dnsDone.Load():
		return ResultDNS
	default:
		return ResultDialTimeout
	}
}

// StatusResult maps an HTTP status code to its result label: 1xx-5xx, with 429
// kept apart from 4xx because rate limiting is what we most want to see.
func StatusResult(code int) string {
	switch {
	case code == http.StatusTooManyRequests:
		return "429"
	case code >= 100 && code < 600:
		return strconv.Itoa(code/100) + "xx"
	default:
		return ResultOther
	}
}

// ErrorResult classifies a request error into a bounded result label. On its
// own it recognizes a connect timeout only when the dialer reports one;
// Transport also uses request phases to classify timeouts.
func ErrorResult(err error) string {
	if err == nil {
		return ResultOther
	}
	if errors.Is(err, context.Canceled) {
		return ResultCanceled
	}
	// gttp wraps resolution failures in ErrBlockedByIPPolicy, so look for
	// the DNS error first.
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return ResultDNS
	}
	if errors.Is(err, gttp.ErrBlockedByIPPolicy) {
		return ResultBlocked
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return ResultConnRefused
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return ResultUnreachable
	}
	// net/http's handshake timeout error is an unexported type.
	if strings.Contains(err.Error(), "TLS handshake timeout") {
		return ResultTLSTimeout
	}
	if isTLSError(err) {
		return ResultTLS
	}
	if isTimeout(err) {
		var opErr *net.OpError
		if errors.As(err, &opErr) && opErr.Op == "dial" {
			return ResultDialTimeout
		}
		return ResultTimeout
	}
	switch {
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.ECONNABORTED),
		errors.Is(err, syscall.EPIPE), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return ResultConnReset
	}
	return ResultOther
}

func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, syscall.ETIMEDOUT) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isTLSError(err error) bool {
	var (
		verifyErr *tls.CertificateVerificationError
		recordErr tls.RecordHeaderError
		alertErr  tls.AlertError
		echErr    *tls.ECHRejectionError
		unknownCA x509.UnknownAuthorityError
		hostErr   x509.HostnameError
		invalid   x509.CertificateInvalidError
	)
	if errors.As(err, &verifyErr) || errors.As(err, &recordErr) || errors.As(err, &alertErr) ||
		errors.As(err, &echErr) || errors.As(err, &unknownCA) || errors.As(err, &hostErr) || errors.As(err, &invalid) {
		return true
	}
	// crypto/tls reports most other handshake failures as plain errors.
	return strings.Contains(err.Error(), "tls: ")
}

var knownMethods = map[string]struct{}{
	http.MethodGet: {}, http.MethodHead: {}, http.MethodPost: {}, http.MethodPut: {},
	http.MethodPatch: {}, http.MethodDelete: {}, http.MethodConnect: {},
	http.MethodOptions: {}, http.MethodTrace: {},
}

func methodLabel(m string) string {
	if m == "" {
		return http.MethodGet
	}
	if _, ok := knownMethods[m]; ok {
		return m
	}
	return "OTHER"
}

// HostLabel normalizes a configured URL or bare host to the form used in the
// host label: lower-case host, with the port only when it is not the scheme's
// default. It returns OtherHost when raw has no host.
func HostLabel(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return OtherHost
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return OtherHost
	}
	if h := urlHost(u); h != "" {
		return h
	}
	return OtherHost
}

func urlHost(u *url.URL) string {
	if u == nil {
		return ""
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return ""
	}
	port := u.Port()
	switch {
	case port == "443" && (u.Scheme == "https" || u.Scheme == "wss"):
		port = ""
	case port == "80" && (u.Scheme == "http" || u.Scheme == "ws"):
		port = ""
	}
	if port == "" {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, port)
}
