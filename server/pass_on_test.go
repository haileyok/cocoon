package server

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/labstack/echo/v4"
)

type countingWriter struct {
	*httptest.ResponseRecorder
	writes int
}

func (w *countingWriter) Write(p []byte) (int, error) {
	w.writes++
	return w.ResponseRecorder.Write(p)
}

// What has arrived of an answer goes out at once, and in one write.
func TestPassThroughWrites(t *testing.T) {
	first, second := bytes.Repeat([]byte("a"), 60_000), bytes.Repeat([]byte("b"), 50_000)
	w := &countingWriter{ResponseRecorder: httptest.NewRecorder()}
	e := echo.New().NewContext(httptest.NewRequest("GET", "/", nil), w)
	body := io.MultiReader(bytes.NewReader(first), checkReader(func() {
		if w.writes != 1 || w.Body.Len() != len(first) {
			t.Errorf("%d bytes in %d writes before the rest came", w.Body.Len(), w.writes)
		}
	}), bytes.NewReader(second), iotest.ErrReader(io.ErrUnexpectedEOF))
	// The struct hides WriteTo, which a service's body doesn't have either.
	err := passThrough(e, &http.Response{StatusCode: 200, Header: http.Header{}, ContentLength: 120_000, Body: io.NopCloser(struct{ io.Reader }{body})})
	if err != io.ErrUnexpectedEOF || w.writes != 2 || !bytes.Equal(w.Body.Bytes(), append(first, second...)) {
		t.Errorf("%d bytes in %d writes, then %v", w.Body.Len(), w.writes, err)
	}
}

// checkReader is empty and calls itself when it is reached.
type checkReader func()

func (f checkReader) Read([]byte) (int, error) { f(); return 0, io.EOF }

// Over the wire: an answer that breaks off doesn't look complete, one without
// a body does, and what is there goes out while the rest is still to come.
func TestPassedOnBodies(t *testing.T) {
	held := make(chan struct{})
	half := strings.Repeat("x", 50000)
	for _, tc := range []struct {
		name, method string
		answer       http.HandlerFunc
		status, get  int
		fails, waits bool
	}{
		{"whole", "GET", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100000")
			_, _ = io.WriteString(w, half)
			w.(http.Flusher).Flush()
			_, _ = io.WriteString(w, half)
		}, 200, 100000, false, false},
		{"breaks off", "GET", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100000")
			_, _ = io.WriteString(w, half)
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}, 200, 50000, true, false},
		{"HEAD", "HEAD", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100000")
		}, 200, 0, false, false},
		{"304", "GET", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "100000")
			w.WriteHeader(304)
		}, 304, 0, false, false},
		{"without a length", "GET", func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, half)
			w.(http.Flusher).Flush()
			select {
			case <-held:
			case <-r.Context().Done():
			}
			_, _ = io.WriteString(w, half)
		}, 200, 100000, false, true},
		{"with a length", "GET", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "100000")
			_, _ = io.WriteString(w, half)
			w.(http.Flusher).Flush()
			select {
			case <-held:
			case <-r.Context().Done():
			}
			_, _ = io.WriteString(w, half)
		}, 200, 100000, false, true},
	} {
		for _, path := range []string{"app.bsky.example.method", "app.bsky.feed.getTimeline"} {
			t.Run(tc.name+"/"+path, func(t *testing.T) {
				if tc.method == "HEAD" && path == "app.bsky.feed.getTimeline" {
					t.Skip("has a route for GET alone")
				}
				s, _, auth, _ := newUpstreamServer(t, nil, tc.answer)
				front := httptest.NewServer(defaultTransferLimits.handler(s.echo))
				defer front.Close()
				front.Client().Timeout = 20 * time.Second
				req, err := http.NewRequest(tc.method, front.URL+"/xrpc/"+path, nil)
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
				n := 0
				if tc.waits {
					// net/http holds the last few KB back.
					if n, err = io.ReadFull(res.Body, make([]byte, 40000)); err != nil {
						t.Fatalf("nothing until the end: %v", err)
					}
					held <- struct{}{}
				}
				rest, err := io.ReadAll(res.Body)
				if n += len(rest); res.StatusCode != tc.status || n != tc.get || (err != nil) != tc.fails {
					t.Errorf("status %d, %d bytes, then %v", res.StatusCode, n, err)
				}
			})
		}
	}
}
