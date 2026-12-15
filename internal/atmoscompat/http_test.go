package atmoscompat

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bluesky-social/indigo/util"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/hashicorp/go-retryablehttp"
)

func TestISO8601Parity(t *testing.T) {
	if httpclient.ISO8601 != util.ISO8601 {
		t.Fatalf("ISO8601 %q, indigo %q", httpclient.ISO8601, util.ISO8601)
	}
}

// TestRetryPolicyParity compares the retry decision for every status code
// and the transport error classes retryablehttp distinguishes.
func TestRetryPolicyParity(t *testing.T) {
	ctx := context.Background()
	canceled, cancel := context.WithCancel(ctx)
	cancel()

	type tc struct {
		name string
		ctx  context.Context
		resp *http.Response
		err  error
	}
	var cases []tc
	for code := 0; code < 1000; code++ {
		cases = append(cases, tc{fmt.Sprint(code), ctx, &http.Response{StatusCode: code, Status: fmt.Sprint(code)}, nil})
		if code%100 == 29 || code == 500 {
			cases = append(cases, tc{fmt.Sprint("canceled-", code), canceled, &http.Response{StatusCode: code}, nil})
		}
	}
	uerr := func(msg string, inner error) error {
		if inner == nil {
			inner = errors.New(msg)
		}
		return &url.Error{Op: "Get", URL: "https://example.com", Err: inner}
	}
	for _, e := range []struct {
		name string
		err  error
	}{
		{"generic", errors.New("boom")},
		{"url-generic", uerr("connection reset by peer", nil)},
		{"redirects", uerr("stopped after 10 redirects", nil)},
		{"scheme", uerr("unsupported protocol scheme \"ftp\"", nil)},
		{"header", uerr("net/http: invalid header field name", nil)},
		{"not-trusted", uerr("x509: certificate is not trusted", nil)},
		{"unknown-authority", uerr("", x509.UnknownAuthorityError{})},
		{"ctx-canceled", context.Canceled},
	} {
		cases = append(cases, tc{"err-" + e.name, ctx, nil, e.err}, tc{"err-canceled-" + e.name, canceled, nil, e.err})
	}

	for _, c := range cases {
		ir, ie := util.XRPCRetryPolicy(c.ctx, c.resp, c.err)
		cr, ce := httpclient.RetryPolicy(c.ctx, c.resp, c.err)
		if ir != cr || (ie == nil) != (ce == nil) || (ie != nil && ie.Error() != ce.Error()) {
			t.Errorf("%s: indigo (%v, %v), cocoon (%v, %v)", c.name, ir, ie, cr, ce)
		}
	}
}

// TestRobustClientParity runs indigo's RobustHTTPClient and cocoon's
// replacement against the same server and compares attempts, the returned
// status and whether an error came back. Retrying cases sleep 1+2+4s, so
// they run in parallel and are skipped under -short.
func TestRobustClientParity(t *testing.T) {
	type outcome struct {
		attempts int32
		status   int
		err      bool
		errText  string
	}
	run := func(t *testing.T, cli *http.Client, method string, status int) outcome {
		var n atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n.Add(1)
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"X"}`))
		}))
		defer srv.Close()
		req, _ := http.NewRequest(method, srv.URL+"/xrpc/x", strings.NewReader(`{"a":1}`))
		resp, err := cli.Do(req)
		o := outcome{err: err != nil}
		if err != nil {
			o.errText = strings.ReplaceAll(err.Error(), srv.URL, "URL")
		}
		if resp != nil {
			o.status = resp.StatusCode
			resp.Body.Close()
		}
		o.attempts = n.Load()
		return o
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		for _, status := range []int{200, 201, 400, 404, 429, 500, 501, 502, 503} {
			retries := status >= 500 && status != 501
			t.Run(fmt.Sprint(method, status), func(t *testing.T) {
				if retries {
					if testing.Short() {
						t.Skip("retrying case sleeps 7s per client")
					}
					t.Parallel()
				}
				var io, co outcome
				done := make(chan struct{})
				go func() { io = run(t, util.RobustHTTPClient(), method, status); close(done) }()
				co = run(t, httpclient.Robust(), method, status)
				<-done
				if io != co {
					t.Fatalf("indigo %+v, cocoon %+v", io, co)
				}
				if retries && co.attempts != 4 {
					t.Fatalf("expected 4 attempts, got %+v", co)
				}
			})
		}
	}
}

// TestRobustClientConfigParity compares the settings the behavioural test
// cannot see without long waits: overall timeout, retry count, wait bounds
// and backoff function.
func TestRobustClientConfigParity(t *testing.T) {
	inner := func(c *http.Client) *retryablehttp.Client {
		rt, ok := c.Transport.(*retryablehttp.RoundTripper)
		if !ok {
			t.Fatalf("transport is %T, want *retryablehttp.RoundTripper", c.Transport)
		}
		return rt.Client
	}
	ic, cc := util.RobustHTTPClient(), httpclient.Robust()
	ir, cr := inner(ic), inner(cc)
	if ic.Timeout != cc.Timeout || ir.RetryMax != cr.RetryMax || ir.RetryWaitMin != cr.RetryWaitMin ||
		ir.RetryWaitMax != cr.RetryWaitMax || ir.HTTPClient.Timeout != cr.HTTPClient.Timeout {
		t.Fatalf("indigo timeout=%v max=%d wait=%v..%v inner=%v; cocoon timeout=%v max=%d wait=%v..%v inner=%v",
			ic.Timeout, ir.RetryMax, ir.RetryWaitMin, ir.RetryWaitMax, ir.HTTPClient.Timeout,
			cc.Timeout, cr.RetryMax, cr.RetryWaitMin, cr.RetryWaitMax, cr.HTTPClient.Timeout)
	}
	if reflect.ValueOf(ir.Backoff).Pointer() != reflect.ValueOf(cr.Backoff).Pointer() {
		t.Fatal("backoff functions differ")
	}
	if ir.ErrorHandler != nil || cr.ErrorHandler != nil || ir.RequestLogHook != nil || cr.RequestLogHook != nil ||
		ir.ResponseLogHook != nil || cr.ResponseLogHook != nil || ir.PrepareRetry != nil || cr.PrepareRetry != nil {
		t.Fatal("unexpected hooks set")
	}
}
