package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Capture is a request an upstream received, as received.
type Capture struct {
	Host    string      `json:"host"`
	Scheme  string      `json:"scheme"`
	Method  string      `json:"method"`
	Path    string      `json:"path"` // escaped, as on the wire
	Query   string      `json:"query"`
	Proto   string      `json:"proto"`
	Headers http.Header `json:"headers"`
	Length  int64       `json:"length"` // -1 when chunked
	Body    []byte      `json:"body"`
	At      time.Time   `json:"at"`
}

// Response is what an upstream answers with.
type Response struct {
	Host    string      `json:"host"`
	Method  string      `json:"method,omitempty"` // any when empty
	Path    string      `json:"path"`             // exact; a trailing * matches a prefix
	Status  int         `json:"status"`
	Headers http.Header `json:"headers,omitempty"`
	Body    []byte      `json:"body,omitempty"`
	Hangup  bool        `json:"hangup,omitempty"` // close the connection without answering
	DelayMs int         `json:"delayMs,omitempty"`

	builtin bool // survives DELETE /respond
}

type Mail struct {
	From string    `json:"from"`
	To   []string  `json:"to"`
	Data string    `json:"data"`
	At   time.Time `json:"at"`
}

// extraZones resolve besides the zone the pair lives in. Both servers refuse
// to fetch from, or accept OAuth clients under, the TLDs test, local,
// localhost, invalid and example, so .test is for checking exactly that.
var extraZones = []string{"test", "conftest.app"}

type world struct {
	ip       netip.Addr
	zones    []string // the pair's own zone first
	backends map[string]*httputil.ReverseProxy

	mu        sync.Mutex
	txts      map[string][]string
	responses []Response // latest match wins
	captures  []Capture
	mails     []Mail
}

func newWorld(ip, zone string, backends map[string]string) *world {
	w := &world{
		ip:       netip.MustParseAddr(ip),
		zones:    []string{zone},
		backends: map[string]*httputil.ReverseProxy{},
		txts:     map[string][]string{},
	}
	for _, z := range extraZones {
		if z != zone {
			w.zones = append(w.zones, z)
		}
	}
	for host, raw := range backends {
		u, err := url.Parse(raw)
		if err != nil {
			log.Fatal(err)
		}
		w.backends[host] = &httputil.ReverseProxy{
			FlushInterval: -1,
			Rewrite: func(r *httputil.ProxyRequest) {
				r.Out.URL.Scheme, r.Out.URL.Host = u.Scheme, u.Host
				r.Out.Host = r.In.Host
				r.SetXForwarded()
				if r.In.ContentLength > 0 {
					r.Out.Body = &sentOn{r.In.Body, r.In.ContentLength}
				}
			},
		}
	}
	// Service DIDs that exist from the start: the AppView both servers are
	// configured with, and the others clients commonly proxy to.
	for _, svc := range []struct{ host, id, typ string }{
		{"appview." + zone, "#bsky_appview", "BskyAppView"},
		{"chat." + zone, "#bsky_chat", "BskyChatService"},
		{"mod." + zone, "#atproto_labeler", "AtprotoLabeler"},
		{"feedgen." + zone, "#bsky_fg", "BskyFeedGenerator"},
	} {
		doc, _ := json.Marshal(map[string]any{
			"@context": []string{"https://www.w3.org/ns/did/v1"},
			"id":       "did:web:" + svc.host,
			"service": []map[string]string{{
				"id": svc.id, "type": svc.typ, "serviceEndpoint": "https://" + svc.host,
			}},
		})
		w.responses = append(w.responses, Response{
			Host: svc.host, Path: "/.well-known/did.json", Status: 200,
			Headers: http.Header{"Content-Type": {"application/json"}}, Body: doc, builtin: true,
		})
	}
	return w
}

// sentOn is a request's body that ends by itself after the bytes that the client announced.
// Otherwise net/http reads on once it has sent them. If the backend's answer is on its way
// to the client by then, the server has closed the body, that read fails, and the answer is
// cut off. It's a copy of cocoon's in server/handle_proxy.go, as this is another module.
type sentOn struct {
	io.ReadCloser
	left int64
}

func (b *sentOn) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, io.EOF
	}
	n, err := b.ReadCloser.Read(p[:min(int64(len(p)), b.left)])
	if b.left -= int64(n); b.left == 0 && err == nil {
		err = io.EOF
	}
	return n, err
}

func (w *world) txt(name string) ([]string, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	t, ok := w.txts[name]
	return t, ok
}

func (w *world) backend(host string) *httputil.ReverseProxy {
	for h, p := range w.backends {
		if host == h || strings.HasSuffix(host, "."+h) {
			return p
		}
	}
	return nil
}

func (w *world) serveHTTP(ca *ca) error {
	srv := &http.Server{Handler: http.HandlerFunc(w.handle)}
	plain, err := net.Listen("tcp", w.ip.String()+":80") // not all addresses: *.refused must refuse
	if err != nil {
		return err
	}
	secure, err := tls.Listen("tcp", w.ip.String()+":443", &tls.Config{
		GetCertificate: ca.get, NextProtos: []string{"http/1.1"},
	})
	if err != nil {
		return err
	}
	errs := make(chan error, 2)
	go func() { errs <- srv.Serve(plain) }()
	go func() { errs <- srv.Serve(secure) }()
	return <-errs
}

func (w *world) handle(rw http.ResponseWriter, r *http.Request) {
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	match := w.response(host, r.Method, r.URL.EscapedPath())
	if match == nil {
		if p := w.backend(host); p != nil {
			p.ServeHTTP(rw, r)
			return
		}
	}

	body, _ := io.ReadAll(r.Body)
	c := Capture{
		Host: host, Scheme: "http", Method: r.Method, Path: r.URL.EscapedPath(), Query: r.URL.RawQuery,
		Proto: r.Proto, Headers: r.Header.Clone(), Length: r.ContentLength, Body: body, At: time.Now().UTC(),
	}
	if r.TLS != nil {
		c.Scheme = "https"
	}
	w.mu.Lock()
	w.captures = append(w.captures, c)
	w.mu.Unlock()

	if match == nil && host == "appview."+w.zones[0] && c.Path == "/xrpc/com.atproto.identity.resolveHandle" {
		w.resolveHandle(rw, r)
		return
	}
	if match == nil {
		if strings.HasPrefix(r.URL.Path, "/.well-known/") {
			http.Error(rw, "not found", http.StatusNotFound)
			return
		}
		rw.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(rw).Encode(map[string]any{
			"echo": true, "method": c.Method, "path": c.Path, "query": c.Query, "bodyLength": len(body),
		})
		return
	}
	if match.DelayMs > 0 {
		time.Sleep(time.Duration(match.DelayMs) * time.Millisecond)
	}
	if match.Hangup {
		panic(http.ErrAbortHandler)
	}
	for k, v := range match.Headers {
		rw.Header()[http.CanonicalHeaderKey(k)] = v
	}
	rw.WriteHeader(match.Status)
	_, _ = rw.Write(match.Body)
}

// resolveHandle answers as a real AppView does. The reference asks it about
// handles that aren't its own, and never looks them up itself.
func (w *world) resolveHandle(rw http.ResponseWriter, r *http.Request) {
	handle := strings.ToLower(r.URL.Query().Get("handle"))
	did := ""
	records, _ := w.txt("_atproto." + handle)
	for _, t := range records {
		did = strings.TrimPrefix(t, "did=")
	}
	if did == "" {
		if m := w.response(handle, "GET", "/.well-known/atproto-did"); m != nil && m.Status == 200 && !m.Hangup {
			did = strings.TrimSpace(string(m.Body))
		}
	}
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	if did == "" {
		rw.WriteHeader(http.StatusBadRequest)
		_, _ = rw.Write([]byte(`{"error":"InvalidRequest","message":"Unable to resolve handle"}`))
		return
	}
	_ = json.NewEncoder(rw).Encode(map[string]string{"did": did})
}

func (w *world) response(host, method, path string) *Response {
	w.mu.Lock()
	defer w.mu.Unlock()
	for i := len(w.responses) - 1; i >= 0; i-- {
		r := w.responses[i]
		if r.Host != host || (r.Method != "" && r.Method != method) {
			continue
		}
		if prefix, ok := strings.CutSuffix(r.Path, "*"); r.Path == path || (ok && strings.HasPrefix(path, prefix)) {
			return &r
		}
	}
	return nil
}

var errBadRequest = errors.New("bad request")
