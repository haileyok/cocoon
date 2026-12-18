package server

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/logging"
)

// TestCutOffAnswerThroughServer is TestProxyUpstreamFailsMidway with all that
// New puts around a handler. Each writer in between has to let the handler
// reach the connection.
func TestCutOffAnswerThroughServer(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body := `{"feed":[` + strings.Repeat(`"x",`, 1000)
		if r.URL.Query().Has("short") { // less than compress waits for
			body = `{"feed":[`
		}
		if r.URL.Query().Has("length") {
			w.Header().Set("Content-Length", fmt.Sprint(len(body)+100))
		}
		_, _ = io.WriteString(w, body)
		_ = http.NewResponseController(w).Flush()
		if !r.URL.Query().Has("whole") {
			panic(http.ErrAbortHandler)
		}
	}))
	t.Cleanup(upstream.Close)

	s := newServerFromArgsWithLogger(t, "test", logging.New(io.Discard, slog.LevelInfo))
	s.config.FallbackProxy = testAppView
	s.proxyHTTPClient = proxyTestHTTPClient(t, upstream)
	cache := identity.NewMemCache(10)
	if err := cache.PutDoc("did:web:appview.test", &identity.DidDoc{Id: "did:web:appview.test", Service: []identity.DidDocService{{Id: "#bsky_appview", ServiceEndpoint: "https://203.0.113.10"}}}); err != nil {
		t.Fatal(err)
	}
	s.passport = identity.NewPassport(upstream.Client(), cache)
	auth := sessionHeader(t, s, s.createTestAccount(t, "alice.pds.test").Did)
	frontend := httptest.NewServer(s.httpd.Handler)
	t.Cleanup(frontend.Close)

	for _, encoding := range []string{"identity", "gzip"} {
		for _, query := range []string{"whole", "whole&short", "", "short", "length", "length&short"} {
			r, err := http.NewRequest("GET", frontend.URL+"/xrpc/app.bsky.example.method?"+query, nil)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Authorization", auth["Authorization"])
			r.Header.Set("Accept-Encoding", encoding) // set here, so the body comes as it was sent
			resp, err := frontend.Client().Do(r)
			if err != nil {
				if strings.Contains(query, "whole") {
					t.Errorf("%s, %q: %v", encoding, query, err)
				}
				continue // failing before the answer is as clear
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if whole := strings.Contains(query, "whole"); whole && (err != nil || resp.StatusCode != 200) {
				t.Errorf("%s, %q: %d, %v", encoding, query, resp.StatusCode, err)
			} else if !whole && err == nil {
				t.Errorf("%s, %q: the cut-off answer arrived as a complete one: %d, %d bytes, Content-Encoding %q", encoding, query, resp.StatusCode, len(body), resp.Header.Get("Content-Encoding"))
			}
		}
	}
}

// TestFirehoseThroughServer: the writers around a handler also have to let the
// websocket package take over the connection.
func TestFirehoseThroughServer(t *testing.T) {
	s := newServerFromArgsWithLogger(t, "test", logging.New(io.Discard, slog.LevelInfo))
	frontend := httptest.NewServer(s.httpd.Handler)
	t.Cleanup(frontend.Close)
	conn, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(frontend.URL, "http")+"/xrpc/com.atproto.sync.subscribeRepos", nil)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("status %d: %v", status, err)
	}
	_ = conn.Close()
}
