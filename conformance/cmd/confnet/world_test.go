package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// heldBody is a request's body. A read after its last byte waits until the answer has
// begun, as one that is slow to come does.
type heldBody struct {
	io.ReadCloser
	left   int64
	answer chan struct{} // closed when the answer has begun
	done   chan struct{} // closed when whoever sends the body has closed it
	once   sync.Once
	extra  error // of a read after the last byte
}

func (b *heldBody) Read(p []byte) (int, error) {
	if b.left > 0 {
		n, err := b.ReadCloser.Read(p)
		b.left -= int64(n)
		return n, err
	}
	<-b.answer
	n, err := b.ReadCloser.Read(p)
	b.extra = err
	return n, err
}

func (b *heldBody) Close() error {
	defer b.once.Do(func() { close(b.done) })
	return b.ReadCloser.Close()
}

// begunWriter closes answer once a part of the answer is on its way.
type begunWriter struct {
	http.ResponseWriter
	once   sync.Once
	answer chan struct{}
}

func (w *begunWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *begunWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	_ = http.NewResponseController(w.ResponseWriter).Flush()
	w.once.Do(func() { close(w.answer) })
	return n, err
}

// A backend that answers as soon as it has the whole body: see sentOn. As
// server/sent_on_test.go in cocoon.
func TestBackendAnswersBeforeTheBodysEnd(t *testing.T) {
	half := strings.Repeat("x", 50_000)
	var body *heldBody
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got, err := io.ReadAll(r.Body); err != nil || len(got) != 10_000 {
			t.Errorf("%d bytes, %v", len(got), err)
		}
		w.Header().Set("Content-Length", "100000")
		_, _ = io.WriteString(w, half)
		_ = http.NewResponseController(w).Flush()
		<-body.done
		if body.extra != nil && body.extra != io.EOF {
			<-r.Context().Done() // Go gives up the connection
			return
		}
		_, _ = io.WriteString(w, half)
	}))
	defer backend.Close()
	w := newWorld("127.0.0.1", "pair.zz", map[string]string{"plc.pair.zz": backend.URL})
	front := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		answer := make(chan struct{})
		body = &heldBody{ReadCloser: r.Body, left: r.ContentLength, answer: answer, done: make(chan struct{})}
		r.Body = body
		w.handle(&begunWriter{ResponseWriter: rw, answer: answer}, r)
	}))
	defer front.Close()
	u, err := url.Parse(front.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}, Timeout: 20 * time.Second}
	defer client.CloseIdleConnections()
	res, err := client.Post("http://plc.pair.zz/did:plc:x", "application/json", strings.NewReader(strings.Repeat("y", 10_000)))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if got, err := io.ReadAll(res.Body); res.StatusCode != 200 || len(got) != 100_000 || err != nil {
		t.Errorf("status %d, %d bytes, then %v; the read after the end: %v", res.StatusCode, len(got), err, body.extra)
	}
}
