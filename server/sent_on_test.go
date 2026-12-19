package server

import (
	"io"
	"net/http"
	"net/http/httptest"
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

// begunWriter closes answer once a part of the answer is on its way to the client. By
// then net/http has closed the request's body.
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

// A service that answers as soon as it has the whole body. Over HTTP/1.1 Go may still read on
// for the body's end when our answer is on its way, and that must not break the answer off.
// Over HTTP/2 it doesn't read on.
func TestAnswerBeforeTheBodysEnd(t *testing.T) {
	half := strings.Repeat("x", 50_000)
	for _, proto := range []string{"HTTP/1.1", "HTTP/2.0"} {
		t.Run(proto, func(t *testing.T) {
			var body *heldBody
			service := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got, err := io.ReadAll(r.Body); err != nil || len(got) != 10_000 || r.Proto != proto {
					t.Errorf("%s: %d bytes, %v", r.Proto, len(got), err)
				}
				w.Header().Set("Content-Length", "100000")
				_, _ = io.WriteString(w, half)
				_ = http.NewResponseController(w).Flush()
				if proto == "HTTP/1.1" { // otherwise it's closed after the answer
					<-body.done
				}
				if body.extra != nil && body.extra != io.EOF {
					<-r.Context().Done() // Go gives up the connection
					return
				}
				_, _ = io.WriteString(w, half)
			}))
			service.EnableHTTP2 = proto == "HTTP/2.0"
			service.StartTLS()
			defer service.Close()
			s, _, auth, _ := newUpstreamServer(t, nil, nil)
			s.proxyHTTPClient = proxyTestHTTPClient(t, service)
			front := httptest.NewServer(defaultTransferLimits.handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				answer := make(chan struct{})
				body = &heldBody{ReadCloser: r.Body, left: r.ContentLength, answer: answer, done: make(chan struct{})}
				r.Body = body
				s.echo.ServeHTTP(&begunWriter{ResponseWriter: w, answer: answer}, r)
			})))
			defer front.Close()
			front.Client().Timeout = 20 * time.Second
			// So large that Go doesn't keep the last of it until it has seen the end.
			req, err := http.NewRequest("POST", front.URL+"/xrpc/app.bsky.example.method", strings.NewReader(strings.Repeat("y", 10_000)))
			if err != nil {
				t.Fatal(err)
			}
			for k, v := range auth {
				req.Header.Set(k, v)
			}
			res, err := front.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if got, err := io.ReadAll(res.Body); res.StatusCode != 200 || len(got) != 100_000 || err != nil {
				t.Errorf("status %d, %d bytes, then %v; the read after the end: %v", res.StatusCode, len(got), err, body.extra)
			}
		})
	}
}
