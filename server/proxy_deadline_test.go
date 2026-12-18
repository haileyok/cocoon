package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/labstack/echo/v4"
)

// untilDone is a body that never ends.
type untilDone struct{ ctx context.Context }

func (b untilDone) Read([]byte) (int, error) {
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (untilDone) Close() error { return nil }

// A service has two minutes for its whole answer. Once that has been read,
// nothing of the request is left, although the client's may go on.
func TestProxyTimeLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var inner context.Context
		s := &Server{proxyHTTPClient: newProxyHTTPClient(), config: &config{}}
		s.proxyHTTPClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			inner = r.Context()
			return &http.Response{StatusCode: 200, Body: untilDone{inner}, Request: r}, nil
		})
		start := time.Now()
		do := func() io.ReadCloser {
			t.Helper()
			req, err := http.NewRequestWithContext(t.Context(), "GET", "https://203.0.113.10/", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := s.doUpstream(req)
			if err != nil {
				t.Fatal(err)
			}
			return resp.Body
		}

		body := do()
		if _, err := io.ReadAll(body); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != 2*time.Minute {
			t.Errorf("after %s: %v", time.Since(start), err)
		}
		body.Close()

		body = do()
		if inner.Err() != nil {
			t.Error("the time was over at once")
		}
		body.Close()
		if inner.Err() == nil {
			t.Error("the limit goes on after the answer is closed")
		}
	})
}

// If the time is over in the middle of the answer, the client can tell that it
// didn't get all of it, whether that is compressed or not.
func TestProxyTimeLimitMidway(t *testing.T) {
	for _, accept := range []string{"identity", "gzip"} {
		synctest.Test(t, func(t *testing.T) {
			s := &Server{proxyHTTPClient: newProxyHTTPClient(), config: &config{}}
			s.proxyHTTPClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Request: r, Body: struct {
					io.Reader
					io.Closer
				}{io.MultiReader(strings.NewReader(`{"feed":[`), untilDone{r.Context()}), untilDone{}}}, nil
			})
			e := echo.New()
			e.Use(compress)
			e.GET("/*", func(e echo.Context) error {
				return s.forward(e, proxyTarget{did: "did:web:appview.test", endpoint: "https://203.0.113.10"}, "", "app.bsky.example.method")
			})
			ours, theirs := net.Pipe()
			server := &http.Server{Handler: defaultTransferLimits.handler(e)}
			go server.Serve(&oneConnListener{conn: ours, closed: make(chan struct{})})
			defer server.Close()
			client := &http.Transport{DisableCompression: true, DialContext: func(context.Context, string, string) (net.Conn, error) { return theirs, nil }}
			defer client.CloseIdleConnections()

			r, err := http.NewRequest("GET", "http://pds.test/xrpc/app.bsky.example.method", nil)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Accept-Encoding", accept)
			start := time.Now()
			resp, err := client.RoundTrip(r)
			if err != nil {
				t.Fatalf("%s: %v", accept, err)
			}
			defer resp.Body.Close()
			if body, err := io.ReadAll(resp.Body); err == nil {
				t.Errorf("%s: the cut-off answer arrived as a complete one: %d %q", accept, resp.StatusCode, body)
			} else {
				t.Logf("%s: %d, %d bytes, %v after %s", accept, resp.StatusCode, len(body), err, time.Since(start))
			}
			if time.Since(start) != 2*time.Minute {
				t.Errorf("%s: it ended after %s", accept, time.Since(start))
			}
		})
	}
}

// oneConnListener has one connection.
type oneConnListener struct {
	conn   net.Conn
	once   sync.Once
	closed chan struct{}
}

func (l *oneConnListener) Accept() (net.Conn, error) {
	if c := l.conn; c != nil {
		l.conn = nil
		return c, nil
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *oneConnListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *oneConnListener) Addr() net.Addr { return &net.TCPAddr{} }
