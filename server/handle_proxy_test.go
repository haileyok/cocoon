package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/labstack/echo/v4"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

func TestProxyRPCPermissions(t *testing.T) {
	const aud = "did:web:appview.test#view"
	const timeline = "app.bsky.feed.getTimeline"
	const feed = "app.bsky.feed.getFeed"
	const skeleton = "app.bsky.feed.getFeedSkeleton"
	rpc := func(method, audience string) string { return "rpc:" + method + "?aud=" + url.QueryEscape(audience) }
	for _, tc := range []struct {
		name, method, nsid, scope, header string
		legacy                            bool
		want                              int
	}{
		{"no RPC grant", "GET", timeline, "atproto", aud, false, 403},
		{"matching GET", "GET", timeline, rpc(timeline, aud), aud, false, 200},
		{"fallback audience", "GET", timeline, rpc(timeline, aud), "", false, 200},
		{"different service", "GET", timeline, rpc(timeline, aud), "did:web:appview.test#other", false, 403},
		{"different DID", "GET", timeline, rpc(timeline, "did:web:other.test#view"), aud, false, 403},
		{"bare DID is not service audience", "GET", timeline, rpc(timeline, "did:web:appview.test"), aud, false, 403},
		{"different method", "GET", timeline, rpc(skeleton, aud), aud, false, 403},
		{"POST denied", "POST", "chat.bsky.convo.sendMessage", "atproto", aud, false, 403},
		{"POST permitted", "POST", "chat.bsky.convo.sendMessage", "transition:chat.bsky", aud, false, 200},
		{"legacy", "GET", timeline, "", aud, true, 200},
		{"feed needs both methods", "GET", feed, rpc(feed, aud), aud, false, 403},
		{"skeleton alone is insufficient", "GET", feed, rpc(skeleton, aud), aud, false, 403},
		{"feed permitted", "GET", feed, rpc(feed, aud) + " " + rpc(skeleton, aud), aud, false, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			type forwarded struct {
				method, path, query, body, auth string
				headers                         http.Header
			}
			seen := make(chan forwarded, 1)
			upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path == "/xrpc/com.atproto.repo.getRecord" {
					io.WriteString(w, `{"uri":"at://did:web:owner.test/app.bsky.feed.generator/test","cid":"bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku","value":{"$type":"app.bsky.feed.generator","did":"did:web:generator.test","displayName":"Test","createdAt":"2026-09-09T00:00:00Z"}}`)
					return
				}
				body, _ := io.ReadAll(r.Body)
				seen <- forwarded{r.Method, r.URL.Path, r.URL.RawQuery, string(body), r.Header.Get("Authorization"), r.Header.Clone()}
				w.Header().Add("Set-Cookie", "session=upstream; Path=/")
				w.Header().Add("Set-Cookie", "other=upstream; Path=/")
				w.Header().Set("Access-Control-Allow-Origin", "https://upstream.test")
				w.Header().Set("Connection", "Content-Language")
				w.Header().Set("Content-Language", "en")
				w.Header().Set("Atproto-Repo-Rev", "test-rev")
				w.Header().Add("Atproto-Content-Labelers", "did:web:labeler-one.test")
				w.Header().Add("Atproto-Content-Labelers", "did:web:labeler-two.test")
				w.Header().Set("Retry-After", "30")
				io.WriteString(w, `{"ok":true}`)
			}))
			t.Cleanup(upstream.Close)
			s := newTestServer(t)
			s.proxyHTTPClient = proxyTestHTTPClient(t, upstream)
			attachOauthProvider(t, s)
			account := s.createTestAccount(t, "proxy.pds.test")
			cache := identity.NewMemCache(10)
			if err := cache.PutDoc("did:web:appview.test", &identity.DidDoc{
				Id: "did:web:appview.test", Service: []identity.DidDocService{
					{Id: "#view", ServiceEndpoint: "https://203.0.113.10"}, {Id: "#other", ServiceEndpoint: "https://203.0.113.10"},
				},
			}); err != nil {
				t.Fatal(err)
			}
			s.passport = identity.NewPassport(upstream.Client(), cache)
			s.config.FallbackProxy = aud
			s.echo = echo.New()
			s.echo.Validator = newTestValidator()
			s.addRoutes()
			query := "limit=3"
			if tc.nsid == feed {
				query = url.Values{"feed": {"at://did:web:owner.test/app.bsky.feed.generator/test"}}.Encode()
			}
			target := "/xrpc/" + tc.nsid + "?" + query
			body := ""
			if tc.method == "POST" {
				body = `{"text":"test"}`
			}
			r := httptest.NewRequest(tc.method, target, strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("atproto-proxy", tc.header)
			r.Header.Set("Cookie", "session=synthetic-pds-cookie")
			r.Header.Set("Proxy-Authorization", "Basic private")
			r.Header.Set("Forwarded", "for=192.0.2.1")
			r.Header.Set("X-Forwarded-For", "192.0.2.1")
			r.Header.Set("Origin", "https://pds.test")
			r.Header.Set("Referer", "https://pds.test/account")
			r.Header.Add("Connection", "X-Atproto-Hop")
			r.Header.Add("Connection", "X-Atproto-Other-Hop")
			r.Header.Set("X-Atproto-Hop", "private")
			r.Header.Set("X-Atproto-Other-Hop", "private")
			r.Header.Set("Accept-Language", "en-NZ")
			r.Header.Set("X-Bsky-Topics", "test-topic")
			r.Header.Set("X-Atproto-Example", "protocol-extension")
			r.Header.Add("Atproto-Accept-Labelers", "did:web:labeler-one.test")
			r.Header.Add("Atproto-Accept-Labelers", "did:web:labeler-two.test")
			if tc.legacy {
				r.Header.Set("Accept-Encoding", "gzip")
				repo, err := s.getRepoActorByDid(context.Background(), account.Did)
				if err != nil {
					t.Fatal(err)
				}
				session, err := s.createSession(context.Background(), &repo.Repo)
				if err != nil {
					t.Fatal(err)
				}
				r.Header.Set("Authorization", "Bearer "+session.AccessToken)
			} else {
				setProxyTestOAuth(t, s, r, account.Did, tc.scope)
			}
			w := httptest.NewRecorder()
			s.echo.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d; body %s", w.Code, tc.want, w.Body.String())
			}
			if tc.want == 403 {
				assertInsufficientScope(t, w.Code, w.Body.Bytes())
				if calls.Load() != 0 {
					t.Fatalf("denied request made %d upstream calls", calls.Load())
				}
				return
			}
			wantCalls := int32(1)
			if tc.nsid == feed {
				wantCalls = 2
			}
			if calls.Load() != wantCalls || len(seen) != 1 {
				t.Fatalf("unexpected upstream calls: %d", calls.Load())
			}
			got := <-seen
			if got.method != tc.method || got.path != "/xrpc/"+tc.nsid || got.query != query || got.body != body || w.Body.String() != `{"ok":true}` {
				t.Fatal("proxy changed the request or response payload")
			}
			for _, name := range []string{"Cookie", "Proxy-Authorization", "DPoP", "Atproto-Proxy", "Forwarded", "X-Forwarded-For", "Origin", "Referer", "Connection", "X-Atproto-Hop", "X-Atproto-Other-Hop"} {
				if got.headers.Get(name) != "" {
					t.Errorf("forwarded private request header %s", name)
				}
			}
			for _, name := range []string{"Set-Cookie", "Access-Control-Allow-Origin", "Connection", "Content-Language"} {
				if w.Header().Get(name) != "" {
					t.Errorf("forwarded unsafe response header %s", name)
				}
			}
			for _, name := range []string{"Content-Type", "Accept-Language", "X-Bsky-Topics", "X-Atproto-Example", "Atproto-Accept-Labelers"} {
				if !reflect.DeepEqual(got.headers.Values(name), r.Header.Values(name)) {
					t.Errorf("changed allowed request header %s: %v", name, got.headers.Values(name))
				}
			}
			encoding := "identity"
			if tc.legacy {
				encoding = "gzip"
			}
			if got.headers.Get("Accept-Encoding") != encoding {
				t.Errorf("upstream Accept-Encoding = %q, want %q", got.headers.Get("Accept-Encoding"), encoding)
			}
			if tc.method == "POST" && got.headers.Get("Content-Length") != fmt.Sprint(len(body)) {
				t.Error("did not preserve POST content length")
			}
			if !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") || w.Header().Get("Atproto-Repo-Rev") != "test-rev" || w.Header().Get("Retry-After") != "30" ||
				!reflect.DeepEqual(w.Header().Values("Atproto-Content-Labelers"), []string{"did:web:labeler-one.test", "did:web:labeler-two.test"}) {
				t.Error("changed allowed response headers or combined repeated values")
			}
			token, _, err := new(jwt.Parser).ParseUnverified(strings.TrimPrefix(got.auth, "Bearer "), jwt.MapClaims{})
			if err != nil {
				t.Fatal(err)
			}
			claims := token.Claims.(jwt.MapClaims)
			wantAud, wantLxm := "did:web:appview.test", tc.nsid
			if tc.nsid == feed {
				wantAud, wantLxm = "did:web:generator.test", skeleton
			}
			if claims["iss"] != account.Did || claims["aud"] != wantAud || claims["lxm"] != wantLxm {
				t.Fatal("incorrect service-auth claims")
			}
			// The XRPC spec requires iat on service-auth tokens.
			iat, iatOK := claims["iat"].(float64)
			exp, expOK := claims["exp"].(float64)
			if !iatOK || !expOK || exp-iat != 60 || time.Since(time.Unix(int64(iat), 0)).Abs() > time.Minute {
				t.Fatalf("iat = %v, exp = %v; want iat now and exp 60s later", claims["iat"], claims["exp"])
			}
		})
	}
}

func setProxyTestOAuth(t *testing.T, s *Server, r *http.Request, did, scope string) {
	t.Helper()
	access := "proxy-test-access"
	proof := newTestDpopProof(t, s, r.Method, "https://"+testHostname+r.URL.String(), &access)
	parsed, _, err := new(jwt.Parser).ParseUnverified(proof, jwt.MapClaims{})
	if err != nil {
		t.Fatal(err)
	}
	keyJSON, err := json.Marshal(parsed.Header["jwk"])
	if err != nil {
		t.Fatal(err)
	}
	key, err := jwk.ParseKey(keyJSON)
	if err != nil {
		t.Fatal(err)
	}
	thumb, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	jkt := base64.RawURLEncoding.EncodeToString(thumb)
	grant := provider.OauthToken{
		Token: access, Sub: did, ClientId: "http://localhost", RefreshToken: "proxy-test-refresh",
		ExpiresAt: time.Now().Add(time.Hour), Parameters: provider.ParRequest{Scope: scope, DpopJkt: &jkt},
	}
	if err := s.db.Create(context.Background(), &grant, nil).Error; err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "DPoP "+access)
	r.Header.Set("DPoP", proof)
}

func TestProxyTransport(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			const payload = `{"text":"streamed request"}`
			var compressed bytes.Buffer
			zip, err := gzip.NewWriterLevel(&compressed, gzip.NoCompression)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := zip.Write(bytes.Repeat([]byte("x"), 3<<20)); err != nil {
				t.Fatal(err)
			}
			if err := zip.Close(); err != nil {
				t.Fatal(err)
			}
			type received struct {
				body     string
				length   int64
				encoding string
				err      error
			}
			seen := make(chan received, 1)
			upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				seen <- received{string(body), r.ContentLength, r.Header.Get("Accept-Encoding"), err}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Encoding", "gzip")
				w.Header().Set("Content-Length", fmt.Sprint(compressed.Len()))
				_, _ = w.Write(compressed.Bytes())
			}))
			t.Cleanup(upstream.Close)
			s := newTestServer(t)
			s.proxyHTTPClient = proxyTestHTTPClient(t, upstream)
			account := s.createTestAccount(t, "transport.pds.test")
			cache := identity.NewMemCache(10)
			if err := cache.PutDoc("did:web:appview.test", &identity.DidDoc{
				Id: "did:web:appview.test", Service: []identity.DidDocService{{Id: "#view", ServiceEndpoint: "https://203.0.113.10"}},
			}); err != nil {
				t.Fatal(err)
			}
			s.passport = identity.NewPassport(upstream.Client(), cache)
			s.config.FallbackProxy = "did:web:appview.test#view"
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
			var body io.Reader
			if method == http.MethodPost {
				body = io.NopCloser(strings.NewReader(payload))
			}
			req, err := http.NewRequest(method, frontend.URL+"/xrpc/app.bsky.example.method", body)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+session.AccessToken)
			req.Header.Set("Accept-Encoding", "gzip")
			req.Header.Set("Content-Type", "application/json")
			client := frontend.Client()
			client.Timeout = 5 * time.Second
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			raw, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != 200 || resp.Uncompressed || resp.Header.Get("Content-Encoding") != "gzip" || resp.ContentLength != int64(compressed.Len()) || !bytes.Equal(raw, compressed.Bytes()) {
				t.Fatalf("gzip response changed: status=%d headers=%v length=%d bytes=%d", resp.StatusCode, resp.Header, resp.ContentLength, len(raw))
			}
			got := <-seen
			wantBody, wantLength := "", int64(0)
			if method == http.MethodPost {
				wantBody, wantLength = payload, -1
			}
			if got.err != nil || got.body != wantBody || got.length != wantLength || got.encoding != "gzip" {
				t.Fatalf("upstream request changed: %+v", got)
			}
		})
	}
}

func TestCopyProxyHeaders(t *testing.T) {
	for _, request := range []bool{true, false} {
		t.Run(fmt.Sprintf("request=%t", request), func(t *testing.T) {
			src := http.Header{
				"content-type": {"application/json"}, "Content-Encoding": {"gzip"}, "Content-Length": {"123"},
				"Content-Language": {"mi"}, "Atproto-Repo-Rev": {"rev"}, "Retry-After": {"15"},
				"Atproto-Content-Labelers": {"one", "two"}, "Atproto-Accept-Labelers": {"three", "four"},
				"Accept-Encoding": {"gzip"}, "Accept-Language": {"en-NZ"}, "X-Bsky-Topics": {"topic"},
				"x-ATPROTO-Extension": {"extension"},
				"cOnNeCtIoN":          {" x-AtProto-Hop, Retry-After ", "ATPROTO-ACCEPT-LABELERS"},
				"X-Atproto-Hop":       {"private"}, "Cookie": {"secret"}, "Set-Cookie": {"upstream"},
				"Authorization": {"private"}, "DPoP": {"proof"}, "Atproto-Proxy": {"routing"},
				"Keep-Alive": {"timeout=5"}, "Proxy-Connection": {"keep-alive"}, "Proxy-Authenticate": {"Basic"},
				"Proxy-Authorization": {"private"}, "Te": {"trailers"}, "Trailer": {"Set-Cookie"},
				"Transfer-Encoding": {"chunked"}, "Upgrade": {"websocket"}, "X-Unknown": {"private"},
				"Access-Control-Allow-Origin": {"https://upstream.test"},
			}
			dst := http.Header{"Set-Cookie": {"pds-owned"}, "Access-Control-Allow-Origin": {"https://client.test"}}
			copyProxyHeaders(dst, src, request)
			want := http.Header{
				"Set-Cookie": {"pds-owned"}, "Access-Control-Allow-Origin": {"https://client.test"},
				"Content-Type": {"application/json"}, "Content-Encoding": {"gzip"}, "Content-Length": {"123"},
			}
			if request {
				want["Accept-Encoding"] = []string{"gzip"}
				want["Accept-Language"] = []string{"en-NZ"}
				want["X-Bsky-Topics"] = []string{"topic"}
				want["X-Atproto-Extension"] = []string{"extension"}
			} else {
				want["Content-Language"] = []string{"mi"}
				want["Atproto-Repo-Rev"] = []string{"rev"}
				want["Atproto-Content-Labelers"] = []string{"one", "two"}
			}
			if !reflect.DeepEqual(dst, want) {
				t.Fatalf("headers = %v, want %v", dst, want)
			}
			src["content-type"][0] = "changed"
			if dst.Get("Content-Type") != "application/json" {
				t.Fatal("copied headers alias the source")
			}
		})
	}
}

// The upstream used to see Go's User-Agent, and a POST without a body arrived
// without a Content-Length.
func TestProxyRequestHeaders(t *testing.T) {
	s, _, auth, up := newUpstreamServer(t, nil, answerJSON(`{}`))
	auth["User-Agent"] = "client/1.0"
	for _, tc := range []struct {
		method, body, length string
	}{{"GET", "", ""}, {"POST", "", "0"}, {"POST", `{"a":1}`, "7"}} {
		r := httptest.NewRequest(tc.method, "/xrpc/app.bsky.example.method", strings.NewReader(tc.body))
		r.Body = io.NopCloser(r.Body) // the request logger wraps it, so an empty one isn't http.NoBody
		for name, value := range auth {
			r.Header.Set(name, value)
		}
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", tc.method, w.Code, w.Body)
		}
		calls := up.take()
		if len(calls) != 1 || calls[0].body != tc.body {
			t.Fatalf("%s: upstream saw %+v", tc.method, calls)
		}
		h := calls[0].header
		if _, sent := h["User-Agent"]; sent {
			t.Errorf("%s: sent User-Agent %q", tc.method, h.Get("User-Agent"))
		}
		if got := h.Get("Content-Length"); got != tc.length {
			t.Errorf("%s %q: Content-Length %q, want %q", tc.method, tc.body, got, tc.length)
		}
	}
}

// Moderation requests and reports that name no service go to the configured
// moderation services. They used to go to the AppView, with its audience.
func TestProxyDefaultServices(t *testing.T) {
	const noHeader, labeler = "", "did:web:labeler.test#atproto_labeler"
	docs := map[string]map[string]string{
		"did:web:mod.test":     {"#atproto_labeler": "https://203.0.113.11"},
		"did:web:report.test":  {"#atproto_labeler": "https://203.0.113.11"},
		"did:web:labeler.test": {"#atproto_labeler": "https://203.0.113.11"},
	}
	for _, tc := range []struct {
		mod, report, method, header, aud string
	}{
		{"did:web:mod.test", "did:web:report.test", "tools.ozone.moderation.emitEvent", noHeader, "did:web:mod.test"},
		{"did:web:mod.test", "did:web:report.test", "tools.ozone.inbox.appealActionedSubject", noHeader, "did:web:mod.test"},
		{"did:web:mod.test", "did:web:report.test", "com.atproto.moderation.createReport", noHeader, "did:web:report.test"},
		{"did:web:mod.test", "did:web:report.test", "com.atproto.moderation.createReport", labeler, "did:web:labeler.test"},
		{"did:web:mod.test", "did:web:report.test", "tools.ozone.server.getConfig", noHeader, "did:web:appview.test"},
		{"did:web:mod.test", "did:web:report.test", "app.bsky.example.method", noHeader, "did:web:appview.test"},
		{"", "did:web:report.test", "tools.ozone.team.addMember", noHeader, ""},
		{"", "", "com.atproto.moderation.createReport", noHeader, ""},
		{"", "", "com.atproto.moderation.createReport", labeler, "did:web:labeler.test"},
	} {
		t.Run(fmt.Sprintf("%s/mod=%s,report=%s,header=%s", tc.method, tc.mod, tc.report, tc.header), func(t *testing.T) {
			s, _, auth, up := newUpstreamServer(t, docs, answerJSON(`{}`))
			if tc.mod != "" {
				s.config.ModProxy = tc.mod + "#atproto_labeler"
			}
			if tc.report != "" {
				s.config.ReportProxy = tc.report + "#atproto_labeler"
			}
			auth["atproto-proxy"] = tc.header
			w := serve(s, "POST", "/xrpc/"+tc.method, `{"a":1}`, auth)
			calls := up.take()
			if tc.aud == "" {
				want := `{"error":"InvalidRequest","message":"No service configured for ` + tc.method + `"}`
				if w.Code != 400 || strings.TrimSpace(w.Body.String()) != want || len(calls) != 0 {
					t.Fatalf("%d %s, upstream saw %+v", w.Code, w.Body, calls)
				}
				return
			}
			if w.Code != 200 || len(calls) != 1 || calls[0].aud != tc.aud || calls[0].lxm != tc.method || calls[0].path != "/xrpc/"+tc.method {
				t.Fatalf("%d %s, upstream saw %+v, want aud %s", w.Code, w.Body, calls, tc.aud)
			}
		})
	}
}

// Express adds a charset on the methods that the reference has a handler for,
// but not on the rest, which it proxies by itself.
func TestProxyContentType(t *testing.T) {
	var contentType string
	s, _, auth, _ := newUpstreamServer(t, nil, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		io.WriteString(w, "{}")
	})
	for _, tc := range []struct{ sent, handled string }{
		{"application/json", "application/json; charset=utf-8"},
		{"Text/HTML; a=b", "Text/HTML; a=b; charset=utf-8"},
		{"text/plain;Charset=latin1", "text/plain;Charset=latin1"},
		{"application/problem+json", "application/problem+json"},
		{"application/octet-stream", "application/octet-stream"},
	} {
		contentType = tc.sent
		for path, want := range map[string]string{
			"app.bsky.example.method":   tc.sent,
			"app.bsky.feed.getTimeline": tc.handled,
			"com.atproto.repo.getRecord?repo=did:web:x.test&collection=a.b.c&rkey=d": tc.handled,
		} {
			if got := serve(s, "GET", "/xrpc/"+path, "", auth).Header().Get("Content-Type"); got != want {
				t.Errorf("%s: %s became %s, want %s", path, tc.sent, got, want)
			}
		}
	}

	// None stays none, over the wire too, where net/http would sniff one.
	for name, answer := range map[string]http.HandlerFunc{
		"204":       func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) },
		"empty 200": func(w http.ResponseWriter, _ *http.Request) { w.Header()["Content-Type"] = nil },
		"200": func(w http.ResponseWriter, _ *http.Request) {
			w.Header()["Content-Type"] = nil
			io.WriteString(w, "<html>")
		},
	} {
		s, _, auth, _ := newUpstreamServer(t, nil, answer)
		front := httptest.NewServer(s.echo)
		defer front.Close()
		r, err := http.NewRequest("GET", front.URL+"/xrpc/app.bsky.example.method", nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range auth {
			r.Header.Set(k, v)
		}
		res, err := front.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if got, ok := res.Header["Content-Type"]; ok || res.StatusCode/100 != 2 {
			t.Errorf("%s: %d with Content-Type %q", name, res.StatusCode, got)
		}
	}
}
