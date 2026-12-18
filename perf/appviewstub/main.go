// Command appviewstub is an AppView for local perf runs. It answers the
// app.bsky and chat.bsky methods that clients call most with canned bodies, as
// fast as it can or after a set delay, so that what is measured is the PDS in
// front of it.
//
// Both cocoon and the reference PDS only talk to an AppView over https, at a
// host that is not a private address. So it makes its own certificate
// authority, writes it to -ca, and is meant to listen on a public-looking
// address of an isolated loopback (see perf/net.sh).
//
// It never checks a token. Never point a real PDS at it.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/gzip"
)

func main() {
	addr := flag.String("addr", "1.2.3.4:443", "where to listen for https")
	control := flag.String("control", "127.0.0.1:2590", "where to listen for /set, /document, /stats and /health, over http")
	names := flag.String("names", "appview.zz", "comma-separated host names to have a certificate for")
	caPath := flag.String("ca", "", "file to write the certificate authority to, in PEM")
	streams := flag.Int("max-streams", 100, "HTTP/2 requests at once on a connection")
	delay := flag.Duration("delay", 0, "wait this long before every answer to a method")
	flag.Parse()

	s := newStub()
	s.delay.Store(int64(*delay))
	cert, ca, err := makeCert(strings.Split(*names, ","))
	if err != nil {
		log.Fatal(err)
	}
	if *caPath != "" {
		if err := os.WriteFile(*caPath, ca, 0o644); err != nil {
			log.Fatal(err)
		}
	}
	srv := &http.Server{
		Addr:      *addr,
		Handler:   http.HandlerFunc(s.serve),
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
		HTTP2:     &http.HTTP2Config{MaxConcurrentStreams: *streams},
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				s.connections.Add(1)
			}
		},
	}
	go func() { log.Fatal(http.ListenAndServe(*control, http.HandlerFunc(s.control))) }()
	log.Printf("appviewstub: https on %s, control on %s", *addr, *control)
	log.Fatal(srv.ListenAndServeTLS("", ""))
}

type answer struct{ plain, gzipped []byte }

func newAnswer(v any) *answer {
	b, err := json.Marshal(v)
	if err != nil {
		log.Fatal(err)
	}
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write(b)
	_ = w.Close()
	return &answer{plain: b, gzipped: buf.Bytes()}
}

type stub struct {
	answers map[string]*answer
	feeds   [101]*answer // by limit

	delay atomic.Int64           // time.Duration
	rev   atomic.Pointer[string] // Atproto-Repo-Rev of every answer, if set

	documents sync.Map // path -> []byte, JSON that /document put there

	requests, http2   atomic.Int64
	inFlight, highest atomic.Int64
	connections       atomic.Int64 // accepted since it started
}

func newStub() *stub {
	s := &stub{answers: map[string]*answer{}}
	for i := range s.feeds {
		s.feeds[i] = newAnswer(map[string]any{"cursor": "2026-01-01T00:00:00.000Z", "feed": feed(i)})
	}
	profile := profileView(1)
	s.answers["app.bsky.actor.getProfile"] = newAnswer(profile)
	s.answers["app.bsky.actor.getProfiles"] = newAnswer(map[string]any{"profiles": []any{profile, profileView(2), profileView(3)}})
	s.answers["app.bsky.notification.getUnreadCount"] = newAnswer(map[string]any{"count": 3})
	s.answers["app.bsky.notification.listNotifications"] = newAnswer(notifications(40))
	s.answers["app.bsky.labeler.getServices"] = newAnswer(map[string]any{"views": []any{}})
	s.answers["chat.bsky.convo.getLog"] = newAnswer(map[string]any{"cursor": "2222222222222", "logs": []any{}})
	s.answers["chat.bsky.convo.listConvos"] = newAnswer(map[string]any{"convos": convos(20)})
	// What both servers ask for before they pass on a getFeed.
	s.answers["com.atproto.repo.getRecord"] = newAnswer(map[string]any{
		"uri": "at://did:web:feedgen.zz/app.bsky.feed.generator/whats-hot", "cid": cid(7),
		"value": map[string]any{"$type": "app.bsky.feed.generator", "did": "did:web:feedgen.zz", "displayName": "hot", "createdAt": "2026-01-01T00:00:00.000Z"},
	})
	s.answers["app.bsky.feed.getFeedGenerator"] = newAnswer(map[string]any{"isOnline": true, "isValid": true, "view": map[string]any{
		"uri": "at://did:web:feedgen.zz/app.bsky.feed.generator/whats-hot", "cid": cid(7), "did": "did:web:feedgen.zz",
		"creator": profileView(4), "displayName": "hot", "indexedAt": "2026-01-01T00:00:00.000Z"}})
	return s
}

func (s *stub) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/.well-known/did.json" {
		writeJSON(w, didDoc(r.Host))
		return
	}
	if doc, ok := s.documents.Load(r.URL.Path); ok {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(doc.([]byte))
		return
	}
	s.requests.Add(1)
	if r.ProtoMajor == 2 {
		s.http2.Add(1)
	}
	n := s.inFlight.Add(1)
	defer s.inFlight.Add(-1)
	for h := s.highest.Load(); n > h && !s.highest.CompareAndSwap(h, n); h = s.highest.Load() {
	}
	if d := time.Duration(s.delay.Load()); d > 0 {
		t := time.NewTimer(d)
		select {
		case <-t.C:
		case <-r.Context().Done():
			t.Stop()
			return
		}
	}
	method := strings.TrimPrefix(r.URL.Path, "/xrpc/")
	a := s.answers[method]
	switch method {
	case "app.bsky.feed.getTimeline", "app.bsky.feed.getFeed", "app.bsky.feed.getAuthorFeed":
		a = s.feeds[limitOf(r, 50, len(s.feeds)-1)]
	}
	if a == nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte("{}"))
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Vary", "Accept-Encoding")
	h.Set("Atproto-Content-Labelers", "did:plc:ar7c4by46qjdydhdevvrndac;redact")
	if rev := s.rev.Load(); rev != nil {
		h.Set("Atproto-Repo-Rev", *rev)
	}
	body := a.plain
	if len(body) > 1024 && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		h.Set("Content-Encoding", "gzip")
		body = a.gzipped
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	_, _ = w.Write(body)
}

func limitOf(r *http.Request, otherwise, most int) int {
	_, rest, ok := strings.Cut(r.URL.RawQuery, "limit=")
	if !ok {
		return otherwise
	}
	digits, _, _ := strings.Cut(rest, "&")
	n, err := strconv.Atoi(digits)
	if err != nil || n < 0 {
		return otherwise
	}
	return min(n, most)
}

// control sets the delay and the revision that answers name, or a document of an
// OAuth client, and says what has been asked for.
func (s *stub) control(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/health":
	case "/set":
		q := r.URL.Query()
		if q.Has("delay") {
			d, err := time.ParseDuration(q.Get("delay"))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			s.delay.Store(int64(d))
		}
		if q.Has("rev") {
			rev := q.Get("rev")
			s.rev.Store(&rev)
			if rev == "" {
				s.rev.Store(nil)
			}
		}
		s.highest.Store(0)
		s.requests.Store(0)
		s.http2.Store(0)
	case "/document": // the body, from now on at ?path=
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.documents.Store(r.URL.Query().Get("path"), body)
	case "/stats":
	default:
		http.NotFound(w, r)
		return
	}
	writeJSON(w, map[string]int64{
		"requests": s.requests.Load(), "http2": s.http2.Load(), "inFlight": s.inFlight.Load(), "highest": s.highest.Load(),
		"connections": s.connections.Load(),
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func didDoc(host string) any {
	host, _, _ = strings.Cut(host, ":")
	did := "did:web:" + host
	service := func(id, kind string) map[string]string {
		return map[string]string{"id": id, "type": kind, "serviceEndpoint": "https://" + host}
	}
	return map[string]any{
		"@context": []string{"https://www.w3.org/ns/did/v1"}, "id": did,
		"service": []any{
			service("#bsky_appview", "BskyAppView"), service("#bsky_chat", "BskyChatService"),
			service("#bsky_notif", "BskyNotificationService"), service("#bsky_fg", "BskyFeedGenerator"),
		},
	}
}

func makeCert(names []string) (cert tls.Certificate, ca []byte, err error) {
	fail := func(err error) (tls.Certificate, []byte, error) {
		return tls.Certificate{}, nil, fmt.Errorf("making a certificate: %w", err)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fail(err)
	}
	from, until := time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour)
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cocoon perf"}, NotBefore: from, NotAfter: until,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, caKey.Public(), caKey)
	if err != nil {
		return fail(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fail(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]}, NotBefore: from, NotAfter: until,
		DNSNames: names, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, key.Public(), caKey)
	if err != nil {
		return fail(err)
	}
	return tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: key},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}), nil
}
