package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/bluesky-social/gttp"
)

// When many requests come at once, they don't each open a connection to the
// service, although one takes a while to open. Nor does one of them have to wait
// for another: the service answers none until it has them all.
func TestProxyOpensFewConnections(t *testing.T) {
	const requests = 2000
	var arrived atomic.Int32
	all := make(chan struct{})
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if arrived.Add(1) == requests {
			close(all)
		}
		select {
		case <-all:
		case <-r.Context().Done():
		}
		io.WriteString(w, "ok")
	}))
	upstream.EnableHTTP2 = true
	upstream.Config.HTTP2 = &http.HTTP2Config{MaxConcurrentStreams: 100}
	upstream.StartTLS()
	t.Cleanup(upstream.Close)
	tlsConfig := upstream.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsConfig.ServerName = "example.com"
	var opened atomic.Int32
	asked := make(chan struct{})
	client := newProxyHTTPClient(
		gttp.WithTLSConfig(tlsConfig),
		gttp.WithDialContext(func(ctx context.Context, network, _ string) (net.Conn, error) {
			opened.Add(1)
			<-asked
			return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
		}),
	)
	t.Cleanup(client.CloseIdleConnections)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for range requests {
		wg.Go(func() {
			req, err := http.NewRequestWithContext(ctx, "GET", "https://203.0.113.10/", nil)
			if err != nil {
				t.Error(err)
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "ok" || resp.ProtoMajor != 2 {
				t.Errorf("%s: %q, %v", resp.Proto, body, err)
			}
		})
	}
	time.Sleep(500 * time.Millisecond) // until they all wait for a connection
	close(asked)
	wg.Wait()
	// Those that were being opened would do. But net/http gives the first one to all that
	// wait, and those that don't fit open more while the others get ready: 400 to 1,300
	// altogether, and 2,300 to 4,300 without proxyMaxConnsPerHost.
	if n := opened.Load(); n >= requests {
		t.Errorf("%d requests opened %d connections", requests, n)
	}
}

// If nobody can connect to the service, everybody hears so within the time that
// connecting may take, also those who have to wait until others have tried.
func TestProxyConnectionTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		refused := errors.New("no answer")
		client := newProxyHTTPClient(gttp.WithDialContext(func(context.Context, string, string) (net.Conn, error) {
			time.Sleep(proxyDialTimeout)
			return nil, refused
		}))
		start := time.Now()
		var tried, waited atomic.Int32
		var wg sync.WaitGroup
		for range 3 * proxyMaxConnsPerHost {
			wg.Go(func() {
				_, err := client.Get("https://203.0.113.10/")
				switch {
				case errors.Is(err, refused):
					tried.Add(1)
				case errors.Is(err, errNoConnection) && errors.Is(err, context.DeadlineExceeded):
					waited.Add(1)
				default:
					t.Error(err)
				}
				if took := time.Since(start); took > proxyDialTimeout+proxyTLSHandshakeTimeout {
					t.Errorf("one was refused after %s", took)
				}
			})
		}
		wg.Wait()
		if tried.Load() < proxyMaxConnsPerHost || waited.Load() == 0 {
			t.Errorf("%d failed to connect and %d waited in vain", tried.Load(), waited.Load())
		}
		time.Sleep(proxyDialTimeout) // until the last dial is over
	})
}

// While nobody can connect to one service, requests to others don't wait. And a
// client that gives up while it waits for a connection is gone at once, and
// nothing is opened for it any more.
func TestProxyOnlyThatServiceWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		stuck, other := errors.New("no answer"), errors.New("the other service")
		var opened atomic.Int32
		client := newProxyHTTPClient(gttp.WithDialContext(func(_ context.Context, _, addr string) (net.Conn, error) {
			if addr != "203.0.113.10:443" {
				return nil, other
			}
			opened.Add(1)
			time.Sleep(proxyDialTimeout)
			return nil, stuck
		}))
		get := func(ctx context.Context, url string) error {
			req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
			if err != nil {
				t.Error(err)
				return nil
			}
			_, err = client.Do(req)
			return err
		}
		start := time.Now()
		var wg sync.WaitGroup
		for range proxyMaxConnsPerHost {
			wg.Go(func() {
				if err := get(t.Context(), "https://203.0.113.10/"); !errors.Is(err, stuck) {
					t.Error(err)
				}
			})
		}
		synctest.Wait()
		impatient, cancel := context.WithCancel(t.Context())
		for range 50 {
			wg.Go(func() {
				if err := get(impatient, "https://203.0.113.10/"); !errors.Is(err, context.Canceled) || time.Since(start) != time.Second {
					t.Errorf("after %s: %v", time.Since(start), err)
				}
			})
		}
		synctest.Wait()
		if err := get(t.Context(), "https://203.0.113.11/"); !errors.Is(err, other) || time.Since(start) != 0 {
			t.Errorf("the other service, after %s: %v", time.Since(start), err)
		}
		time.Sleep(time.Second)
		cancel()
		wg.Wait()
		time.Sleep(proxyDialTimeout)
		if n := opened.Load(); n != proxyMaxConnsPerHost {
			t.Errorf("opened %d connections, want %d", n, proxyMaxConnsPerHost)
		}
	})
}
