package server

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/identity"
)

func gzipped(body string) string {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	_, _ = io.WriteString(z, body)
	_ = z.Close()
	return b.String()
}

// Clients of an XRPC method expect a JSON error, whatever the service or a
// proxy in front of it answers.
func TestProxyRebuildsUpstreamErrors(t *testing.T) {
	const jsonType = "application/json"
	for _, tc := range []struct {
		name         string
		status       int
		contentType  string
		encoding     string
		body         string
		wantStatus   int
		want         string
		wantEncoding string
	}{
		{"own error", 400, jsonType, "", `{"error":"Foo","message":"bar","extra":1}`, 400, `{"error":"Foo","message":"bar"}`, ""},
		{"no message", 403, jsonType, "", `{"error":"Foo"}`, 403, `{"error":"Foo","message":"Forbidden"}`, ""},
		{"not strings", 400, jsonType, "", `{"error":1,"message":{}}`, 400, `{"error":"InvalidRequest","message":"Invalid Request"}`, ""},
		{"other JSON type", 400, "application/problem+json; charset=utf-8", "", `{"error":"Foo","message":"bar"}`, 400, `{"error":"Foo","message":"bar"}`, ""},
		{"no content type", 400, "", "", `{"error":"Foo","message":"bar"}`, 400, `{"error":"Foo","message":"bar"}`, ""},
		{"broken JSON", 400, jsonType, "", `{oops`, 400, `{"error":"InvalidRequest","message":"Invalid Request"}`, ""},
		{"404 page", 404, "text/html", "", `<html>`, 404, `{"error":"XRPCNotSupported","message":"XRPC Not Supported"}`, ""},
		{"429", 429, jsonType, "", `{"error":"RateLimitExceeded","message":"slow"}`, 429, `{"error":"RateLimitExceeded","message":"slow"}`, ""},
		{"500", 500, jsonType, "", `{"error":"InternalServerError","message":"boom"}`, 502, `{"error":"InternalServerError","message":"boom"}`, ""},
		{"500 page", 500, "text/html", "", `<html>`, 502, `{"error":"UpstreamFailure","message":"Upstream Failure"}`, ""},
		{"502 page", 502, "text/html", "", `<html>`, 502, `{"error":"UpstreamFailure","message":"Upstream Failure"}`, ""},
		{"503", 503, "text/plain", "", ``, 503, `{"error":"NotEnoughResources","message":"Not Enough Resources"}`, ""},
		{"504", 504, "", "", ``, 504, `{"error":"UpstreamTimeout","message":"Upstream Timeout"}`, ""},
		{"unknown status", 520, "text/html", "", `<html>`, 520, `{"error":"InternalServerError","message":"Internal Server Error"}`, ""},
		{"gzip", 400, jsonType, "gzip", gzipped(`{"error":"Foo","message":"bar"}`), 400, `{"error":"Foo","message":"bar"}`, ""},
		{"broken gzip", 400, jsonType, "gzip", `nope`, 400, `{"error":"InvalidRequest","message":"Invalid Request"}`, ""},
		{"only the client can decode it", 400, jsonType, "br", `brotli`, 400, `brotli`, "br"},
		{"page only the client can decode", 400, "text/html", "br", `brotli`, 400, `{"error":"InvalidRequest","message":"Invalid Request"}`, ""},
		{"too long", 400, jsonType, "", `{"error":"Foo","message":"` + strings.Repeat("x", maxUpstreamErrorBytes) + `"}`, 400, `{"error":"InvalidRequest","message":"Invalid Request"}`, ""},
		{"gzip too long", 400, jsonType, "gzip", gzipped(`{"error":"Foo","message":"` + strings.Repeat("x", maxUpstreamErrorBytes) + `"}`), 400, `{"error":"InvalidRequest","message":"Invalid Request"}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, auth, _ := newUpstreamServer(t, nil, func(w http.ResponseWriter, r *http.Request) {
				w.Header()["Content-Type"] = nil
				if tc.contentType != "" {
					w.Header().Set("Content-Type", tc.contentType)
				}
				if tc.encoding != "" {
					w.Header().Set("Content-Encoding", tc.encoding)
				}
				w.Header().Set("Retry-After", "9")
				w.Header().Set("Atproto-Repo-Rev", "rev")
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			})
			for _, method := range []string{"GET", "POST"} {
				w := serve(s, method, "/xrpc/app.bsky.example.method", "", auth)
				if w.Code != tc.wantStatus || strings.TrimSpace(w.Body.String()) != tc.want || w.Header().Get("Content-Type") != "application/json; charset=utf-8" {
					t.Errorf("%s: got %d %.200s %v\nwant %d %s", method, w.Code, w.Body, w.Header(), tc.wantStatus, tc.want)
				}
				if got := w.Header().Get("Content-Encoding"); got != tc.wantEncoding {
					t.Errorf("%s: content encoding %q, want %q", method, got, tc.wantEncoding)
				}
			}
		})
	}
}

func TestProxyUpstreamUnreachable(t *testing.T) {
	const want = `{"error":"UpstreamFailure","message":"Upstream service unreachable"}`
	s, _, auth, _ := newUpstreamServer(t, map[string]map[string]string{
		"did:web:plain.test": {"#svc": "http://203.0.113.10"},
		"did:web:path.test":  {"#svc": "https://203.0.113.10/path"},
		"did:web:down.test":  {"#svc": "https://203.0.113.10:1"},
	}, func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler) // hangs up without an answer
	})
	for _, header := range []string{"", "did:web:plain.test#svc", "did:web:path.test#svc", "did:web:down.test#svc"} {
		auth["atproto-proxy"] = header
		for _, method := range []string{"GET", "POST"} {
			w := serve(s, method, "/xrpc/app.bsky.example.method", "", auth)
			if w.Code != 502 || strings.TrimSpace(w.Body.String()) != want {
				t.Errorf("%s to %q: %d %s", method, header, w.Code, w.Body)
			}
		}
	}
}

// A service that fails while it is sending its answer must not leave the
// client with a response that looks complete.
func TestProxyUpstreamFailsMidway(t *testing.T) {
	s, _, auth, _ := newUpstreamServer(t, nil, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"feed":[`)
		_ = http.NewResponseController(w).Flush()
		panic(http.ErrAbortHandler)
	})
	s.echo.Use(compress)
	frontend := httptest.NewServer(defaultTransferLimits.handler(s.echo))
	t.Cleanup(frontend.Close)
	for _, accept := range []string{"identity", "gzip"} {
		r, err := http.NewRequest("GET", frontend.URL+"/xrpc/app.bsky.example.method", nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", auth["Authorization"])
		r.Header.Set("Accept-Encoding", accept)
		resp, err := frontend.Client().Do(r)
		if err != nil {
			continue // failing before the response is as clear
		}
		defer resp.Body.Close()
		if body, err := io.ReadAll(resp.Body); err == nil {
			t.Errorf("accepting %s, the cut-off response arrived as a complete one: %d %s", accept, resp.StatusCode, body)
		}
	}
}

func TestProxyTargetErrors(t *testing.T) {
	plc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "z") {
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(404)
	}))
	t.Cleanup(plc.Close)
	web := &http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host {
		case "failing.test":
			return &http.Response{StatusCode: 500, Body: http.NoBody, Request: r}, nil
		case "down.test":
			return nil, &net.DNSError{Err: "no such host", Name: "down.test", IsNotFound: true}
		}
		return http.DefaultTransport.RoundTrip(r)
	})}
	s, _, auth, up := newUpstreamServer(t, nil, answerJSON(`{}`))
	s.passport = identity.NewPassport(web, identity.NewMemCache(10), identity.WithPlcURL(plc.URL))
	const noDoc = "could not resolve proxy did"
	for header, want := range map[string]string{
		"#svc":                                 "no did specified in proxy header",
		"did:web:x.test":                       "no service id specified in proxy header",
		"did:web:x.test#":                      "no service id specified in proxy header",
		"did:web:x.test#a#b":                   "invalid proxy header format",
		"did:web:x.test #svc":                  "proxy header cannot contain spaces",
		"nope#svc":                             noDoc,
		"did:web:failing.test#s":               noDoc,
		"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa#svc": noDoc,
		"did:web:down.test#s":                  "",
		"did:plc:zzzzzzzzzzzzzzzzzzzzzzzz#svc": "",
	} {
		auth["atproto-proxy"] = header
		wantStatus, wantBody := 400, fmt.Sprintf(`{"error":"InvalidRequest","message":%q}`, want)
		if want == "" { // we don't know whether the DID exists
			wantStatus, wantBody = 500, `{"error":"InternalServerError","message":"Internal Server Error"}`
		}
		w := serve(s, "GET", "/xrpc/app.bsky.example.method", "", auth)
		if w.Code != wantStatus || strings.TrimSpace(w.Body.String()) != wantBody {
			t.Errorf("%q: got %d %s, want %d %s", header, w.Code, w.Body, wantStatus, wantBody)
		}
	}

	delete(auth, "atproto-proxy")
	s.config.FallbackProxy = ""
	w := serve(s, "GET", "/xrpc/app.bsky.example.method", "", auth)
	if want := `{"error":"InvalidRequest","message":"No service configured for app.bsky.example.method"}`; w.Code != 400 || strings.TrimSpace(w.Body.String()) != want {
		t.Errorf("no default service: %d %s", w.Code, w.Body)
	}
	if calls := up.take(); len(calls) != 0 {
		t.Errorf("the upstream was called: %+v", calls)
	}
}

// The client can't help it when the AppView from the settings has no usable DID
// document. Being told of a bad request, it would not try again.
func TestProxyConfiguredServiceUnresolvable(t *testing.T) {
	s, _, auth, _ := newUpstreamServer(t, nil, answerJSON(`{}`))
	s.passport = identity.NewPassport(&http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 503, Body: http.NoBody, Request: r}, nil
	})}, identity.NewMemCache(10))
	const want = `{"error":"UpstreamFailure","message":"Upstream service unreachable"}`
	for _, header := range []string{"", testAppView} {
		auth["atproto-proxy"] = header
		for _, path := range []string{
			"/xrpc/app.bsky.example.method",
			getFeedPath(testFeed),
			"/xrpc/com.atproto.repo.getRecord?repo=did:web:elsewhere.test&collection=app.bsky.feed.post&rkey=a",
		} {
			if w := serve(s, "GET", path, "", auth); w.Code != 502 || strings.TrimSpace(w.Body.String()) != want {
				t.Errorf("header %q, %s: %d %s", header, path, w.Code, w.Body)
			}
		}
	}
	auth["atproto-proxy"] = "did:web:other.test#bsky_appview"
	if w := serve(s, "GET", "/xrpc/app.bsky.example.method", "", auth); w.Code != 400 {
		t.Errorf("a service the client chose: %d %s", w.Code, w.Body)
	}
}

// A service's id in its DID document may have the DID in front.
func TestProxyTargetFullServiceID(t *testing.T) {
	s, _, auth, up := newUpstreamServer(t, map[string]map[string]string{
		"did:web:full.test": {"did:web:full.test#svc": "https://203.0.113.11"},
	}, answerJSON(`{}`))
	auth["atproto-proxy"] = "did:web:full.test#svc"
	if w := serve(s, "GET", "/xrpc/app.bsky.example.method", "", auth); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if calls := up.take(); len(calls) != 1 || calls[0].host != "203.0.113.11" || calls[0].aud != "did:web:full.test" {
		t.Fatalf("upstream saw %+v", calls)
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
