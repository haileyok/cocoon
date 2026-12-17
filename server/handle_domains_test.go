package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/bluesky-social/gttp"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/xrpc"
)

func TestHandleDomainsFor(t *testing.T) {
	got, err := handleDomainsFor("pds.example.com", nil)
	if err != nil || !reflect.DeepEqual(got, []string{".pds.example.com"}) {
		t.Fatalf("default: got %v, %v", got, err)
	}

	got, err = handleDomainsFor("pds.example.com", []string{" .Example.Social ", ".other.example"})
	if err != nil || !reflect.DeepEqual(got, []string{".example.social", ".other.example"}) {
		t.Fatalf("configured: got %v, %v", got, err)
	}

	for _, bad := range [][]string{{"example.social"}, {"."}, {""}} {
		if _, err := handleDomainsFor("pds.example.com", bad); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}

func handleDomainsServer(t *testing.T) *Server {
	t.Helper()
	s := newTestServer(t)
	s.config.HandleDomains = []string{".example.social"}
	return s
}

func TestDescribeServerOffersHandleDomains(t *testing.T) {
	s := handleDomainsServer(t)
	e, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.server.describeServer", "", nil)
	if err := s.handleDescribeServer(e); err != nil {
		t.Fatal(err)
	}
	var body ComAtprotoServerDescribeServerResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(body.AvailableUserDomains, []string{".example.social"}) {
		t.Fatalf("availableUserDomains = %v", body.AvailableUserDomains)
	}
}

func atprotoDid(t *testing.T, s *Server, host string) *httptest.ResponseRecorder {
	t.Helper()
	e, rec := newRequestContext(http.MethodGet, "/.well-known/atproto-did", "", nil)
	e.Request().Host = host
	if err := s.handleAtprotoDid(e); err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestAtprotoDidServesHandleDomains(t *testing.T) {
	s := handleDomainsServer(t)
	acct := s.createTestAccount(t, "alice.example.social")

	if rec := atprotoDid(t, s, "alice.example.social"); rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != acct.Did {
		t.Fatalf("handle on the handle domain: %d %q", rec.Code, rec.Body.String())
	}
	if rec := atprotoDid(t, s, "nobody.example.social"); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown handle: %d", rec.Code)
	}
	if rec := atprotoDid(t, s, "alice."+testHostname); rec.Code != http.StatusNotFound {
		t.Fatalf("a name under the hostname is not a handle domain any more: %d", rec.Code)
	}
	if rec := atprotoDid(t, s, testHostname); rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != s.config.Did {
		t.Fatalf("hostname still answers with the server DID: %d %q", rec.Code, rec.Body.String())
	}
	if rec := atprotoDid(t, s, "example.social"); rec.Code != http.StatusNotFound {
		t.Fatalf("unowned root of handle domain: %d %q", rec.Code, rec.Body.String())
	}
	rootAcct := s.createTestAccount(t, "example.social")
	if rec := atprotoDid(t, s, "example.social"); rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != rootAcct.Did {
		t.Fatalf("existing account on root of handle domain: %d %q", rec.Code, rec.Body.String())
	}
}

func TestResolveHandleAnswersHandleDomainsLocally(t *testing.T) {
	s := handleDomainsServer(t)
	s.config.Hostname = "pds.example.social"
	acct := s.createTestAccount(t, "alice.example.social")

	resolve := func(srv *Server, handle string) *httptest.ResponseRecorder {
		e, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.identity.resolveHandle?handle="+handle, "", nil)
		if err := srv.handleResolveHandle(e); err != nil {
			t.Fatal(err)
		}
		return rec
	}

	// s.passport is nil here, so these only pass without a network lookup.
	if rec := resolve(s, "alice.example.social"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), acct.Did) {
		t.Fatalf("local handle: %d %q", rec.Code, rec.Body.String())
	}
	for _, missing := range []string{"nobody.example.social", "pds.example.social"} {
		rec := resolve(s, missing)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "HandleNotFound") {
			t.Fatalf("unknown handle on a handle domain (%s): %d %q", missing, rec.Code, rec.Body.String())
		}
	}

	// Default configuration (handle domain derived from Hostname): the PDS hostname
	// itself stays local-only and returns HandleNotFound instead of falling through.
	defaultSrv := newTestServer(t)
	defaultSrv.config.Hostname = "example.social"
	defaultSrv.config.HandleDomains = nil
	if rec := resolve(defaultSrv, "example.social"); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "HandleNotFound") {
		t.Fatalf("default PDS hostname: %d %q", rec.Code, rec.Body.String())
	}
}

type notFoundRoundTripper struct{}

func (notFoundRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{
		StatusCode: http.StatusNotFound,
		Body:       io.NopCloser(strings.NewReader("not found")),
		Header:     make(http.Header),
		Request:    r,
	}, nil
}

func TestResolveHandleResolvesRootOfHandleDomainAndReturns400OnMiss(t *testing.T) {
	const (
		staleDid = "did:plc:cccccccccccccccccccccccc"
		rootDid  = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	)

	s := handleDomainsServer(t)
	s.config.Hostname = "pds.example.social"
	cache := identity.NewMemCache(10)
	if err := cache.PutDid("example.social", staleDid); err != nil {
		t.Fatal(err)
	}
	s.passport = identity.NewPassport(
		&http.Client{Transport: notFoundRoundTripper{}},
		cache,
		identity.WithTXTLookup(func(ctx context.Context, name string) ([]string, error) {
			if name == "_atproto.example.social." {
				return []string{"did=" + rootDid}, nil
			}
			return nil, nil
		}),
	)

	resolve := func(handle string) *httptest.ResponseRecorder {
		e, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.identity.resolveHandle?handle="+handle, "", nil)
		if err := s.handleResolveHandle(e); err != nil {
			t.Fatal(err)
		}
		return rec
	}

	// Bare root of a separate handle domain falls through to fresh external verification,
	// bypassing any stale cached DID and updating the normalized cache entry.
	rec := resolve("Example.Social")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), rootDid) {
		t.Fatalf("root of handle domain: got %d %q, want 200 with %s", rec.Code, rec.Body.String(), rootDid)
	}
	if cached, ok := cache.GetDid("example.social"); !ok || cached != rootDid {
		t.Fatalf("expected refreshed normalized cache entry for example.social, got %q %v", cached, ok)
	}
	if _, ok := cache.GetDid("Example.Social"); ok {
		t.Fatalf("mixed-case key should not be stored in cache")
	}

	// Unresolved external handle returns 400 InvalidRequest, not 500.
	rec = resolve("unverified.custom.com")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unresolved external handle: got %d %q, want 400", rec.Code, rec.Body.String())
	}
	var errBody map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil {
		t.Fatalf("decoding error body %q: %v", rec.Body.String(), err)
	}
	if errBody["error"] != "InvalidRequest" || errBody["message"] != "Unable to resolve handle" {
		t.Fatalf("unresolved external handle body = %+v", errBody)
	}
}

func TestResolveHandleClassifiesNotFoundAndServerErrors(t *testing.T) {
	const did = "did:plc:z72i7hdynmk6r22z27h6tvur"
	dnsNotFound := &net.DNSError{Err: "no such host", Name: "_atproto.nobody.custom.com.", IsNotFound: true}
	dnsBroken := &net.DNSError{Err: "server misbehaving", Name: "_atproto.nobody.custom.com."}

	cases := []struct {
		name     string
		handle   string
		txtRecs  []string
		txtErr   error
		webRT    handleUpdateRoundTripper
		wantCode int
		wantSub  string
	}{
		{
			name:   "definitive miss returns 400",
			handle: "nobody.custom.com",
			webRT: func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			},
			wantCode: http.StatusBadRequest,
			wantSub:  "Unable to resolve handle",
		},
		{
			name:   "website returning HTML page returns 400",
			handle: "nobody.custom.com",
			webRT: func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("<html>hello</html>")), Header: make(http.Header)}, nil
			},
			wantCode: http.StatusBadRequest,
			wantSub:  "Unable to resolve handle",
		},
		{
			name:   "nonexistent domain on DNS and gttp well-known returns 400",
			handle: "nobody.custom.com",
			txtErr: dnsNotFound,
			webRT: func(r *http.Request) (*http.Response, error) {
				return nil, fmt.Errorf("%w: resolve nobody.custom.com: %w", gttp.ErrBlockedByIPPolicy, dnsNotFound)
			},
			wantCode: http.StatusBadRequest,
			wantSub:  "Unable to resolve handle",
		},
		{
			name:     "reserved TLD returns 400",
			handle:   "nobody.local",
			wantCode: http.StatusBadRequest,
			wantSub:  "Unable to resolve handle",
		},
		{
			name:   "transient DNS error with well-known 404 returns 500",
			handle: "nobody.custom.com",
			txtErr: dnsBroken,
			webRT: func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			},
			wantCode: http.StatusInternalServerError,
			wantSub:  "InternalServerError",
		},
		{
			name:   "transient HTTP 421 misdirected request returns 500",
			handle: "nobody.custom.com",
			webRT: func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusMisdirectedRequest, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			},
			wantCode: http.StatusInternalServerError,
			wantSub:  "InternalServerError",
		},
		{
			name:   "transient HTTP 425 too early returns 500",
			handle: "nobody.custom.com",
			webRT: func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusTooEarly, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			},
			wantCode: http.StatusInternalServerError,
			wantSub:  "InternalServerError",
		},
		{
			name:   "transient HTTP 503 returns 500",
			handle: "nobody.custom.com",
			webRT: func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("boom")), Header: make(http.Header)}, nil
			},
			wantCode: http.StatusInternalServerError,
			wantSub:  "InternalServerError",
		},
		{
			name:   "transient HTTP transport timeout returns 500",
			handle: "nobody.custom.com",
			webRT: func(r *http.Request) (*http.Response, error) {
				return nil, http.ErrHandlerTimeout
			},
			wantCode: http.StatusInternalServerError,
			wantSub:  "InternalServerError",
		},
		{
			name:   "well-known succeeds despite broken DNS",
			handle: "nobody.custom.com",
			txtErr: dnsBroken,
			webRT: func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(did + "\n")), Header: make(http.Header)}, nil
			},
			wantCode: http.StatusOK,
			wantSub:  did,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			webRT := tc.webRT
			if webRT == nil {
				webRT = func(r *http.Request) (*http.Response, error) {
					return nil, fmt.Errorf("unexpected HTTP request to %s", r.URL)
				}
			}
			s := handleDomainsServer(t)
			s.passport = identity.NewPassport(
				&http.Client{Transport: webRT},
				identity.NewMemCache(10),
				identity.WithTXTLookup(func(ctx context.Context, name string) ([]string, error) {
					return tc.txtRecs, tc.txtErr
				}),
			)
			e, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.identity.resolveHandle?handle="+tc.handle, "", nil)
			if err := s.handleResolveHandle(e); err != nil {
				t.Fatal(err)
			}
			if rec.Code != tc.wantCode || !strings.Contains(rec.Body.String(), tc.wantSub) {
				t.Fatalf("got %d %q, want %d containing %q", rec.Code, rec.Body.String(), tc.wantCode, tc.wantSub)
			}
		})
	}
}

func TestNormalizeAndValidateHandle(t *testing.T) {
	s := handleDomainsServer(t)
	s.config.Hostname = "pds.example.social"
	cache := identity.NewMemCache(10)
	if err := cache.PutDid("alice.custom.com", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"); err != nil {
		t.Fatal(err)
	}
	if err := cache.PutDid("example.social", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"); err != nil {
		t.Fatal(err)
	}
	s.passport = identity.NewPassport(nil, cache)
	ctx := context.Background()

	cases := []struct {
		handle, did, want, code string
	}{
		{"admin.example.social", "", "", "HandleNotAvailable"},
		{"Support.example.social", "", "", "HandleNotAvailable"},
		{"k1ke.example.social", "", "", "InvalidHandle"},
		{"k1ke.custom.com", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "", "InvalidHandle"},
		{"Alice.Example.Social", "", "alice.example.social", ""},
		{"al.example.social", "", "", "InvalidHandle"},
		{"averyveryverylonghandle.example.social", "", "", "InvalidHandle"},
		{"a.b.example.social", "", "", "InvalidHandle"},
		{"alice.example.internal", "", "", "InvalidHandle"},
		{"not a handle", "", "", "InvalidHandle"},
		{"alice.custom.com", "", "", "UnsupportedDomain"},
		{"alice.custom.com", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "alice.custom.com", ""},
		{"alice.custom.com", "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", "", "InvalidRequest"},
		{"example.social", "", "", "UnsupportedDomain"},
		{"Example.Social", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "example.social", ""},
		{"example.social", "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", "", "InvalidRequest"},
	}
	for _, c := range cases {
		got, err := s.normalizeAndValidateHandle(ctx, c.handle, c.did, "")
		code := ""
		if err != nil {
			code = xrpcErrorName(t, err)
		}
		if code != c.code || (c.code == "" && got != c.want) {
			t.Errorf("%q (did %q): got %q, %q, want %q, %q", c.handle, c.did, got, code, c.want, c.code)
		}
	}
}

func TestNormalizeAndValidateHandleRefusesTheHostname(t *testing.T) {
	s := handleDomainsServer(t)
	s.config.Hostname = "pds.example.social"
	if _, err := s.normalizeAndValidateHandle(context.Background(), "PDS.example.social", "", ""); err == nil || xrpcErrorName(t, err) != "HandleNotAvailable" {
		t.Fatalf("the PDS hostname was accepted as a handle: %v", err)
	}
	if got, err := s.normalizeAndValidateHandle(context.Background(), "alice.example.social", "", ""); err != nil || got != "alice.example.social" {
		t.Fatalf("a handle beside the hostname was refused: %q %v", got, err)
	}
	// Outside the handle domains it is like any other name.
	s.config.Hostname = "pds.elsewhere.social"
	if _, err := s.normalizeAndValidateHandle(context.Background(), "pds.elsewhere.social", "", ""); err == nil || xrpcErrorName(t, err) != "UnsupportedDomain" {
		t.Fatalf("the PDS hostname outside the handle domains: %v", err)
	}
}

// An account whose handle is one that is no longer given out keeps it: setting
// it again, which repairs a DID document, must work.
func TestNormalizeAndValidateHandleKeepsAnAccountsOwn(t *testing.T) {
	s := handleDomainsServer(t)
	for _, handle := range []string{"admin.example.social", "k1ke.example.social"} {
		if got, err := s.normalizeAndValidateHandle(context.Background(), handle, "did:plc:x", handle); err != nil || got != handle {
			t.Errorf("%s, which the account has: %q, %v", handle, got, err)
		}
		if _, err := s.normalizeAndValidateHandle(context.Background(), handle, "did:plc:x", "alice.example.social"); err == nil {
			t.Errorf("%s was given to an account with another handle", handle)
		}
	}
}

func xrpcErrorName(t *testing.T, err error) string {
	t.Helper()
	var xe *xrpc.Error
	if !errors.As(err, &xe) {
		t.Fatalf("not an XRPC error: %v", err)
	}
	return xe.Name
}

func TestNormalizeAndValidateHandleClassifiesResolutionErrors(t *testing.T) {
	const (
		did      = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
		otherDid = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	)
	dnsBroken := &net.DNSError{Err: "server misbehaving", Name: "_atproto.alice.custom.com."}

	cases := []struct {
		name         string
		cancel       bool
		txtRecs      []string
		txtErr       error
		webRT        handleUpdateRoundTripper
		wantOK       bool
		wantCode     int
		wantErr      string
		wantMsg      string
		wantLogLevel string
		wantCause    bool
	}{
		{
			name:    "matching DID succeeds",
			txtRecs: []string{"did=" + did},
			webRT: func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			},
			wantOK: true,
		},
		{
			name: "definitive miss returns 400",
			webRT: func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			},
			wantCode:     http.StatusBadRequest,
			wantErr:      "InvalidRequest",
			wantMsg:      "External handle did not resolve to DID",
			wantLogLevel: "level=DEBUG",
		},
		{
			name:    "wrong DID returns 400",
			txtRecs: []string{"did=" + otherDid},
			webRT: func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			},
			wantCode: http.StatusBadRequest,
			wantErr:  "InvalidRequest",
			wantMsg:  "External handle did not resolve to DID",
		},
		{
			name:   "transient DNS failure with well-known 404 returns 500",
			txtErr: dnsBroken,
			webRT: func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
			},
			wantCode:  http.StatusInternalServerError,
			wantErr:   "InternalServerError",
			wantMsg:   "Internal Server Error",
			wantCause: true,
		},
		{
			name: "transient HTTP 503 returns 500",
			webRT: func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("unavailable")), Header: make(http.Header)}, nil
			},
			wantCode:  http.StatusInternalServerError,
			wantErr:   "InternalServerError",
			wantMsg:   "Internal Server Error",
			wantCause: true,
		},
		{
			name:   "canceled context returns 500",
			cancel: true,
			webRT: func(r *http.Request) (*http.Response, error) {
				return nil, r.Context().Err()
			},
			wantCode:  http.StatusInternalServerError,
			wantErr:   "InternalServerError",
			wantMsg:   "Internal Server Error",
			wantCause: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := handleDomainsServer(t)
			var logBuf bytes.Buffer
			s.logger = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
			s.passport = identity.NewPassport(
				&http.Client{Transport: tc.webRT},
				identity.NewMemCache(10),
				identity.WithTXTLookup(func(ctx context.Context, name string) ([]string, error) {
					if err := ctx.Err(); err != nil {
						return nil, err
					}
					return tc.txtRecs, tc.txtErr
				}),
			)
			ctx := context.Background()
			if tc.cancel {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			got, err := s.normalizeAndValidateHandle(ctx, "Alice.Custom.Com", did, "")
			logs := logBuf.String()
			if tc.wantLogLevel == "" {
				if logs != "" {
					t.Fatalf("logs = %q, want empty", logs)
				}
			} else if !strings.Contains(logs, tc.wantLogLevel) || !strings.Contains(logs, "handle=alice.custom.com") {
				t.Fatalf("logs = %q, want %s and handle=alice.custom.com", logs, tc.wantLogLevel)
			}
			if tc.wantOK {
				if err != nil || got != "alice.custom.com" {
					t.Fatalf("got (%q, %v), want (%q, nil)", got, err, "alice.custom.com")
				}
				return
			}
			if err == nil {
				t.Fatalf("got nil error (handle %q), want %d", got, tc.wantCode)
			}
			e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.identity.updateHandle", "", nil)
			// What went wrong is for the log, which Write puts it in.
			if cause := errors.Unwrap(err); (cause != nil) != tc.wantCause || tc.wantCause && !strings.Contains(cause.Error(), "alice.custom.com") {
				t.Fatalf("cause = %v, want one: %t", cause, tc.wantCause)
			}
			if err := xrpc.Write(e, err); err != nil {
				t.Fatal(err)
			}
			if rec.Code != tc.wantCode {
				t.Fatalf("respond got %d %q, want %d", rec.Code, rec.Body.String(), tc.wantCode)
			}
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("unmarshal response %q: %v", rec.Body.String(), err)
			}
			wantBody := map[string]string{"error": tc.wantErr, "message": tc.wantMsg}
			if !reflect.DeepEqual(body, wantBody) {
				t.Fatalf("respond body = %v, want %v", body, wantBody)
			}
		})
	}

	t.Run("updateHandle returns 500 on transient resolution failure without changing handle", func(t *testing.T) {
		s := handleDomainsServer(t)
		acct := s.createTestAccount(t, "alice.example.social")
		s.passport = identity.NewPassport(
			&http.Client{Transport: handleUpdateRoundTripper(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("unavailable")), Header: make(http.Header)}, nil
			})},
			identity.NewMemCache(10),
			identity.WithTXTLookup(func(ctx context.Context, name string) ([]string, error) {
				return nil, nil
			}),
		)
		repoActor, err := s.getRepoActorByDid(context.Background(), acct.Did)
		if err != nil {
			t.Fatal(err)
		}
		e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.identity.updateHandle", `{"handle":"alice.custom.com"}`, nil)
		e.Set("repo", repoActor)
		if err := s.handleIdentityUpdateHandle(e); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("updateHandle got %d %q, want 500", rec.Code, rec.Body.String())
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("unmarshal response %q: %v", rec.Body.String(), err)
		}
		wantBody := map[string]string{"error": "InternalServerError", "message": "Internal Server Error"}
		if !reflect.DeepEqual(body, wantBody) {
			t.Fatalf("updateHandle body = %v, want %v", body, wantBody)
		}
		after, err := s.getRepoActorByDid(context.Background(), acct.Did)
		if err != nil {
			t.Fatal(err)
		}
		if after.Handle != "alice.example.social" {
			t.Fatalf("handle changed to %q after transient failure", after.Handle)
		}
	})
}

func TestCreateAccountRefusesHandlesOutsideTheDomains(t *testing.T) {
	s := handleDomainsServer(t)
	for handle, code := range map[string]string{
		"bright-flint.pds.internal": "InvalidHandle",
		"alice.custom.com":          "UnsupportedDomain",
	} {
		body, _ := json.Marshal(map[string]string{"handle": handle, "email": "a@test.invalid", "password": "correct-horse-battery-staple"})
		c, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.createAccount", string(body), nil)
		if err := s.handleCreateAccount(c); err != nil {
			t.Fatal(err)
		}
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), code) {
			t.Errorf("%s: got %d %s, want 400 %s", handle, rec.Code, rec.Body.String(), code)
		}
	}
}

// The reference's resolveHandle and /.well-known/atproto-did look the handle
// up with getAccount, which skips deactivated and taken-down accounts; on a
// service handle domain the miss is HandleNotFound (resolveHandle) or 404
// (well-known) rather than the hidden account's DID.
func TestHandleResolutionSkipsHiddenAccounts(t *testing.T) {
	s := handleDomainsServer(t)
	s.config.Hostname = "pds.example.social"

	resolve := func(handle string) *httptest.ResponseRecorder {
		e, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.identity.resolveHandle?handle="+handle, "", nil)
		if err := s.handleResolveHandle(e); err != nil {
			t.Fatal(err)
		}
		return rec
	}

	for _, tc := range []struct {
		name, handle, update string
		value                any
	}{
		{"deactivated", "deactivated.example.social", "deactivated", true},
		{"taken down", "takendown.example.social", "takedown_ref", "mod-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			acct := s.createTestAccount(t, tc.handle)
			if rec := resolve(tc.handle); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), acct.Did) {
				t.Fatalf("active account: %d %q", rec.Code, rec.Body.String())
			}
			if err := s.db.Client().Exec("UPDATE repos SET "+tc.update+" = ? WHERE did = ?", tc.value, acct.Did).Error; err != nil {
				t.Fatal(err)
			}

			rec := resolve(tc.handle)
			if rec.Code != http.StatusBadRequest || strings.Contains(rec.Body.String(), acct.Did) {
				t.Fatalf("resolveHandle: %d %q, want 400 without the DID", rec.Code, rec.Body.String())
			}
			var body map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body["error"] != "HandleNotFound" || body["message"] != "Unable to resolve handle" {
				t.Fatalf("resolveHandle error body = %v", body)
			}
			if rec := atprotoDid(t, s, tc.handle); rec.Code != http.StatusNotFound {
				t.Fatalf("well-known: %d %q, want 404", rec.Code, rec.Body.String())
			}
		})
	}
}
