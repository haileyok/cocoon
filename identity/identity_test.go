package identity

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bluesky-social/gttp"
	"github.com/haileyok/cocoon/internal/helpers"
)

func TestNormalizePlcURL(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{name: "empty uses default", in: "", want: DefaultPlcURL},
		{name: "whitespace uses default", in: "   ", want: DefaultPlcURL},
		{name: "https kept", in: "https://plc.example.com", want: "https://plc.example.com"},
		{name: "http allowed for local testing", in: "http://localhost:2582", want: "http://localhost:2582"},
		{name: "trailing slash trimmed", in: "http://localhost:2582/", want: "http://localhost:2582"},
		{name: "path prefix kept", in: "https://example.com/plc/", want: "https://example.com/plc"},
		{name: "missing scheme rejected", in: "localhost:2582", wantErr: true},
		{name: "non-http scheme rejected", in: "ftp://plc.example.com", wantErr: true},
		{name: "missing host rejected", in: "https://", wantErr: true},
		{name: "query rejected", in: "https://plc.example.com?x=1", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizePlcURL(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got %q", tc.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("NormalizePlcURL(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestDidToDocUrlUsesPlcURL(t *testing.T) {
	got, err := DidToDocUrl("http://localhost:2582", "did:plc:abcdefghijklmnopqrstuvwx")
	if err != nil {
		t.Fatal(err)
	}
	if want := "http://localhost:2582/did:plc:abcdefghijklmnopqrstuvwx"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	got, err = DidToDocUrl("", "did:plc:abcdefghijklmnopqrstuvwx")
	if err != nil {
		t.Fatal(err)
	}
	if want := "https://plc.directory/did:plc:abcdefghijklmnopqrstuvwx"; got != want {
		t.Fatalf("empty plc url: got %q, want %q", got, want)
	}

	// did:web resolution never touches the PLC directory.
	got, err = DidToDocUrl("http://localhost:2582", "did:web:example.com")
	if err != nil {
		t.Fatal(err)
	}
	if want := "https://example.com/.well-known/did.json"; got != want {
		t.Fatalf("did:web: got %q, want %q", got, want)
	}
}

// fakePlc serves a minimal PLC directory and records requested paths.
func fakePlc(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		switch r.URL.Path {
		case "/did:plc:abcdefghijklmnopqrstuvwx":
			json.NewEncoder(w).Encode(DidDoc{Id: "did:plc:abcdefghijklmnopqrstuvwx"})
		case "/did:plc:abcdefghijklmnopqrstuvwx/data":
			json.NewEncoder(w).Encode(DidData{Did: "did:plc:abcdefghijklmnopqrstuvwx"})
		case "/did:plc:abcdefghijklmnopqrstuvwx/log/audit":
			json.NewEncoder(w).Encode(DidAuditLog{{Did: "did:plc:abcdefghijklmnopqrstuvwx"}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &paths
}

func TestFetchHelpersUseConfiguredPlcURL(t *testing.T) {
	srv, paths := fakePlc(t)
	ctx := context.Background()

	doc, err := FetchDidDoc(ctx, srv.Client(), srv.URL, "did:plc:abcdefghijklmnopqrstuvwx")
	if err != nil {
		t.Fatalf("FetchDidDoc: %v", err)
	}
	if doc.Id != "did:plc:abcdefghijklmnopqrstuvwx" {
		t.Fatalf("unexpected doc id %q", doc.Id)
	}

	data, err := FetchDidData(ctx, srv.Client(), srv.URL, "did:plc:abcdefghijklmnopqrstuvwx")
	if err != nil {
		t.Fatalf("FetchDidData: %v", err)
	}
	if data.Did != "did:plc:abcdefghijklmnopqrstuvwx" {
		t.Fatalf("unexpected data did %q", data.Did)
	}

	log, err := FetchDidAuditLog(ctx, srv.Client(), srv.URL, "did:plc:abcdefghijklmnopqrstuvwx")
	if err != nil {
		t.Fatalf("FetchDidAuditLog: %v", err)
	}
	if len(log) != 1 || log[0].Did != "did:plc:abcdefghijklmnopqrstuvwx" {
		t.Fatalf("unexpected audit log %+v", log)
	}

	want := []string{"/did:plc:abcdefghijklmnopqrstuvwx", "/did:plc:abcdefghijklmnopqrstuvwx/data", "/did:plc:abcdefghijklmnopqrstuvwx/log/audit"}
	if len(*paths) != len(want) {
		t.Fatalf("paths = %v, want %v", *paths, want)
	}
	for i := range want {
		if (*paths)[i] != want[i] {
			t.Fatalf("paths = %v, want %v", *paths, want)
		}
	}
}

func TestPassportUsesConfiguredPlcURL(t *testing.T) {
	srv, paths := fakePlc(t)

	p := NewPassport(nil, NewMemCache(10), WithPlcURL(srv.URL))
	doc, err := p.FetchDoc(context.Background(), "did:plc:abcdefghijklmnopqrstuvwx")
	if err != nil {
		t.Fatalf("FetchDoc: %v", err)
	}
	if doc.Id != "did:plc:abcdefghijklmnopqrstuvwx" {
		t.Fatalf("unexpected doc id %q", doc.Id)
	}
	if len(*paths) != 1 || (*paths)[0] != "/did:plc:abcdefghijklmnopqrstuvwx" {
		t.Fatalf("fake PLC was not queried as expected: %v", *paths)
	}
}

func TestPassportBlocksPrivateWebFetches(t *testing.T) {
	var connections atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(DidDoc{Id: "did:web:localhost"})
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	srv.StartTLS()
	defer srv.Close()
	p := NewPassport(nil, NewMemCache(10), WithPlcURL(srv.URL))
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"127.0.0.1", "localhost", "::1", "::ffff:127.0.0.1", "10.0.0.1", "169.254.169.254"} {
		t.Run(host, func(t *testing.T) {
			// A did:web names a bare host (port 443). An IPv6 literal isn't a
			// valid did:web host at all, so it's refused before any lookup.
			_, err := p.FetchDoc(context.Background(), "did:web:"+host)
			if strings.Contains(host, ":") {
				if err == nil {
					t.Fatal("DID fetch: want an error")
				}
			} else if !errors.Is(err, gttp.ErrBlockedByIPPolicy) {
				t.Fatalf("DID fetch: want IP-policy rejection, got %v", err)
			}
			host = net.JoinHostPort(host, port)
			_, err = ResolveHandleFromWellKnown(context.Background(), p.h, host)
			if !errors.Is(err, gttp.ErrBlockedByIPPolicy) {
				t.Fatalf("handle fetch: want IP-policy rejection, got %v", err)
			}
		})
	}
	if connections.Load() != 0 {
		t.Fatalf("private web server received %d connections", connections.Load())
	}
}

func TestPassportPublicWebFetches(t *testing.T) {
	for _, mode := range []string{"document", "redirect", "private-redirect", "oversized"} {
		t.Run(mode, func(t *testing.T) {
			const did = "did:web:203.0.113.10"
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/.well-known/atproto-did" {
					fmt.Fprint(w, did)
					return
				}
				switch mode {
				case "redirect":
					if r.URL.Path != "/document" {
						http.Redirect(w, r, "/document", http.StatusFound)
						return
					}
				case "private-redirect":
					http.Redirect(w, r, "https://127.0.0.1/document", http.StatusFound)
					return
				case "oversized":
					fmt.Fprint(w, `{"id":"`+did+`"}`+strings.Repeat(" ", helpers.SafeFetchClientMaxBodyBytes))
					return
				}
				json.NewEncoder(w).Encode(DidDoc{Id: did})
			}))
			defer srv.Close()
			roots := x509.NewCertPool()
			roots.AddCert(srv.Certificate())
			client := gttp.New(
				gttp.WithStrictSSRFProtection(), gttp.WithNoProxy(), gttp.WithNoRetries(),
				gttp.WithMaxResponseBodyBytes(helpers.SafeFetchClientMaxBodyBytes),
				gttp.WithTimeout(time.Second),
				gttp.WithTLSConfig(&tls.Config{RootCAs: roots, ServerName: "example.com"}),
				gttp.WithDialContext(func(ctx context.Context, network, address string) (net.Conn, error) {
					// gttp must approve the logical public address before this test-only dial.
					if address != "203.0.113.10:443" {
						return nil, fmt.Errorf("unexpected dial: %s", address)
					}
					return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
				}),
			)
			defer client.CloseIdleConnections()
			p := NewPassport(client, NewMemCache(10))
			doc, err := p.FetchDoc(context.Background(), did)
			switch mode {
			case "private-redirect":
				if !errors.Is(err, gttp.ErrBlockedByIPPolicy) {
					t.Fatalf("want IP-policy rejection, got %v", err)
				}
			case "oversized":
				if !errors.Is(err, gttp.ErrResponseTooLarge) {
					t.Fatalf("want response size rejection, got %v", err)
				}
			default:
				if err != nil || doc.Id != did {
					t.Fatalf("document: %+v, error: %v", doc, err)
				}
				resolved, err := ResolveHandleFromWellKnown(context.Background(), client, "203.0.113.10")
				if err != nil || resolved != did {
					t.Fatalf("handle: %q, error: %v", resolved, err)
				}
			}
		})
	}
}

func TestPassportPlcFetchLimits(t *testing.T) {
	for _, mode := range []string{"redirect", "oversized", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			var redirected atomic.Int64
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				redirected.Add(1)
				json.NewEncoder(w).Encode(DidDoc{Id: "did:plc:abcdefghijklmnopqrstuvwx"})
			}))
			defer target.Close()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch mode {
				case "redirect":
					http.Redirect(w, r, target.URL, http.StatusFound)
				case "oversized":
					json.NewEncoder(w).Encode(DidDoc{Id: strings.Repeat("x", helpers.SafeFetchClientMaxBodyBytes+1)})
				case "cancel":
					<-r.Context().Done()
				}
			}))
			defer srv.Close()
			p := NewPassport(nil, NewMemCache(10), WithPlcURL(srv.URL))
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_, err := p.FetchDoc(ctx, "did:plc:abcdefghijklmnopqrstuvwx")
			if err == nil {
				t.Fatal("expected fetch rejection")
			}
			if mode == "oversized" && !errors.Is(err, gttp.ErrResponseTooLarge) {
				t.Fatalf("want response size rejection, got %v", err)
			}
			if mode == "cancel" && !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("want deadline error, got %v", err)
			}
			if redirected.Load() != 0 {
				t.Fatalf("PLC redirect reached another server: %d requests", redirected.Load())
			}
		})
	}
}

func TestDidToDocUrlRefusesMalformedDids(t *testing.T) {
	for _, did := range []string{
		"did:plc:aaaa/../../admin/secret?drop=1",
		"did:plc:abcdefghijklmnopqrstuvwx/x",
		"did:plc:ABCDEFGHIJKLMNOPQRSTUVWX",
		"did:plc:abc.def",
		"did:plc:abc%2F..",
		"did:plc:",
		"did:web:example.com/path",
		"did:web:example.com?x=1",
		"did:web:user@internal.test",
		"did:web:example.com%3A8080",
		"did:web:example.com:8080",
		"did:web:",
		"did:web:-bad.example",
	} {
		if u, err := DidToDocUrl("http://plc.test", did); err == nil {
			t.Errorf("%q: got %q, want an error", did, u)
		}
	}
	for _, did := range []string{"did:plc:abcdefghijklmnopqrstuvwx", "did:web:example.com", "did:web:203.0.113.10", "did:web:localhost"} {
		if _, err := DidToDocUrl("http://plc.test", did); err != nil {
			t.Errorf("%q: %v", did, err)
		}
	}
}

func TestParseHandleTXTRecords(t *testing.T) {
	const (
		didA = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
		didB = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
		didW = "did:web:example.com"
	)

	cases := []struct {
		name    string
		recs    []string
		want    string
		wantErr bool
	}{
		{name: "single did:plc", recs: []string{"did=" + didA}, want: didA},
		{name: "single did:web", recs: []string{"did=" + didW}, want: didW},
		{
			name: "ignores non-did TXT records",
			recs: []string{"v=spf1 -all", didA, "atproto=" + didA, "did=" + didA, "google-site-verification=abc"},
			want: didA,
		},
		{name: "empty records", recs: nil, wantErr: true},
		{name: "no did prefix", recs: []string{"v=spf1 -all", didA}, wantErr: true},
		{name: "multiple distinct did records", recs: []string{"did=" + didA, "did=" + didB}, wantErr: true},
		{name: "duplicate identical did records", recs: []string{"did=" + didA, "did=" + didA}, wantErr: true},
		{name: "invalid did before valid did", recs: []string{"did=not-a-did", "did=" + didA}, wantErr: true},
		{name: "valid did before invalid did", recs: []string{"did=" + didA, "did=not-a-did"}, wantErr: true},
		{name: "trailing space in did record", recs: []string{"did=" + didA + " "}, wantErr: true},
		{name: "empty did value", recs: []string{"did="}, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseHandleTXTRecords(tc.recs)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseHandleTXTRecords(%q) = %q, want error", tc.recs, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseHandleTXTRecords(%q): unexpected error: %v", tc.recs, err)
			}
			if got != tc.want {
				t.Fatalf("parseHandleTXTRecords(%q) = %q, want %q", tc.recs, got, tc.want)
			}
		})
	}
}

func TestResolveHandleFromWellKnownTrimsWhitespace(t *testing.T) {
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"

	cases := []struct {
		name    string
		status  int
		body    string
		want    string
		wantErr bool
	}{
		{name: "bare did", status: http.StatusOK, body: did, want: did},
		{name: "201 created", status: http.StatusCreated, body: did + "\n", want: did},
		{name: "204 no content", status: http.StatusNoContent, body: "", wantErr: true},
		{name: "404 not found", status: http.StatusNotFound, body: did, wantErr: true},
		{name: "trailing LF", status: http.StatusOK, body: did + "\n", want: did},
		{name: "trailing CRLF", status: http.StatusOK, body: did + "\r\n", want: did},
		{name: "leading and trailing whitespace", status: http.StatusOK, body: " \n " + did + " \r\n ", want: did},
		{name: "multiple lines with second did", status: http.StatusOK, body: did + "\ndid:plc:bbbbbbbbbbbbbbbbbbbbbbbb\n", wantErr: true},
		{name: "whitespace only", status: http.StatusOK, body: "  \n\t ", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/.well-known/atproto-did" {
					http.NotFound(w, r)
					return
				}
				w.WriteHeader(tc.status)
				if tc.body != "" {
					fmt.Fprint(w, tc.body)
				}
			}))
			defer srv.Close()

			host := strings.TrimPrefix(srv.URL, "https://")
			got, err := ResolveHandleFromWellKnown(context.Background(), srv.Client(), host)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("status %d body %q: got %q, want error", tc.status, tc.body, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("status %d body %q: unexpected error: %v", tc.status, tc.body, err)
			}
			if got != tc.want {
				t.Fatalf("status %d body %q: got %q, want %q", tc.status, tc.body, got, tc.want)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPassportResolveHandleContextAndNormalizedCache(t *testing.T) {
	const (
		did  = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
		didB = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	)

	t.Run("canceled context stops before well-known fallback", func(t *testing.T) {
		var httpCalls atomic.Int64
		cli := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			httpCalls.Add(1)
			return nil, errors.New("unexpected http call")
		})}
		p := NewPassport(cli, NewMemCache(10), WithTXTLookup(func(ctx context.Context, name string) ([]string, error) {
			return nil, ctx.Err()
		}))

		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		if _, err := p.ResolveHandle(ctx, "example.social"); !errors.Is(err, context.Canceled) {
			t.Fatalf("got err %v, want context.Canceled", err)
		}
		if httpCalls.Load() != 0 {
			t.Fatalf("expected 0 HTTP fallback calls on canceled context, got %d", httpCalls.Load())
		}
	})

	t.Run("rejects reserved TLDs before DNS or HTTPS lookup", func(t *testing.T) {
		var dnsCalls, httpCalls atomic.Int64
		cli := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			httpCalls.Add(1)
			return nil, errors.New("unexpected http call")
		})}
		p := NewPassport(cli, NewMemCache(10), WithTXTLookup(func(ctx context.Context, name string) ([]string, error) {
			dnsCalls.Add(1)
			return []string{"did=" + did}, nil
		}))

		for _, bad := range []string{
			"alice.local",
			"alice.internal",
			"alice.example",
			"alice.invalid",
			"alice.localhost",
			"alice.onion",
			"alice.arpa",
			"alice.alt",
		} {
			if got, err := p.ResolveHandle(context.Background(), bad); err == nil {
				t.Errorf("%q: got %q, want reserved TLD error", bad, got)
			}
		}
		if dnsCalls.Load() != 0 || httpCalls.Load() != 0 {
			t.Fatalf("expected 0 network calls for reserved TLDs, got dns=%d http=%d", dnsCalls.Load(), httpCalls.Load())
		}
	})

	t.Run("duplicate TXT records fall back to HTTPS well-known", func(t *testing.T) {
		var httpCalls atomic.Int64
		cli := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			httpCalls.Add(1)
			if r.URL.String() != "https://example.social/.well-known/atproto-did" {
				return nil, fmt.Errorf("unexpected URL %s", r.URL.String())
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(didB + "\n")),
				Header:     make(http.Header),
			}, nil
		})}
		p := NewPassport(cli, NewMemCache(10), WithTXTLookup(func(ctx context.Context, name string) ([]string, error) {
			return []string{"did=" + did, "did=" + didB}, nil
		}))

		got, err := p.ResolveHandle(context.Background(), "example.social")
		if err != nil || got != didB {
			t.Fatalf("fallback resolve: got %q, %v; want %q", got, err, didB)
		}
		if httpCalls.Load() != 1 {
			t.Fatalf("expected 1 HTTPS fallback call, got %d", httpCalls.Load())
		}
	})

	t.Run("normalizes handle for lookup, cache, and BustDid", func(t *testing.T) {
		var lookups atomic.Int64
		var seenName string
		cache := NewMemCache(10)
		cli := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, errors.New("unexpected http call")
		})}
		p := NewPassport(cli, cache, WithTXTLookup(func(ctx context.Context, name string) ([]string, error) {
			lookups.Add(1)
			seenName = name
			if lookups.Load() == 1 {
				return []string{"did=" + did}, nil
			}
			return []string{"did=" + didB}, nil
		}))

		got, err := p.ResolveHandle(context.Background(), "Alice.Example.Social")
		if err != nil || got != did {
			t.Fatalf("first resolve: %q, %v", got, err)
		}
		if seenName != "_atproto.alice.example.social." {
			t.Fatalf("TXT lookup name = %q, want _atproto.alice.example.social.", seenName)
		}
		if cached, ok := cache.GetDid("alice.example.social"); !ok || cached != did {
			t.Fatalf("normalized cache entry missing: %q %v", cached, ok)
		}
		if _, ok := cache.GetDid("Alice.Example.Social"); ok {
			t.Fatalf("mixed-case key should not be cached")
		}

		// Second call in lowercase should hit the cache.
		got, err = p.ResolveHandle(context.Background(), "alice.example.social")
		if err != nil || got != did {
			t.Fatalf("cached resolve: %q, %v", got, err)
		}
		if lookups.Load() != 1 {
			t.Fatalf("expected 1 TXT lookup with cache hit, got %d", lookups.Load())
		}

		// BustDid with mixed casing evicts the normalized cache entry.
		if err := p.BustDid(context.Background(), "ALICE.Example.Social"); err != nil {
			t.Fatalf("BustDid: %v", err)
		}
		if _, ok := cache.GetDid("alice.example.social"); ok {
			t.Fatalf("cache entry should have been evicted by mixed-case BustDid")
		}
		got, err = p.ResolveHandle(context.Background(), "alice.example.social")
		if err != nil || got != didB {
			t.Fatalf("resolve after BustDid: got %q, %v; want %q", got, err, didB)
		}
		if lookups.Load() != 2 {
			t.Fatalf("expected 2 TXT lookups after BustDid, got %d", lookups.Load())
		}
	})
}
