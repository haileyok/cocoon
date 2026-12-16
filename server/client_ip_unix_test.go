package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/labstack/echo/v4"
)

// serveOnUnixSocket serves s as Serve does for a "unix:" address: the
// listener from serveListener, and the http.Server and echo that New built,
// with its IP extractor and middleware. It returns a client that dials the
// socket, so the test plays the reverse proxy in front of it.
func serveOnUnixSocket(t *testing.T, s *Server) *http.Client {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cocoon.sock")
	ln, err := serveListener(t.Context(), "unix:"+path)
	if err != nil {
		t.Fatalf("listen on unix socket: %v", err)
	}
	go func() { _ = s.httpd.Serve(ln) }()
	t.Cleanup(func() { _ = s.httpd.Close() })
	return unixHTTPClient(path)
}

type clientIPProbe struct {
	IP         string `json:"ip"`
	RemoteAddr string `json:"remote_addr"`
}

// addClientIPProbe adds a route reporting the client IP echo extracts, which
// is what every rate limit keys on.
func addClientIPProbe(s *Server) {
	s.echo.GET("/test/client-ip", func(c echo.Context) error {
		return c.JSON(http.StatusOK, clientIPProbe{IP: c.RealIP(), RemoteAddr: c.Request().RemoteAddr})
	})
}

// proxied sends a request as a reverse proxy would, with one
// X-Forwarded-For header line per entry of xff (none if xff is empty).
func proxied(t *testing.T, client *http.Client, method, path string, xff []string, contentType, body string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, "http://"+testHostname+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for _, v := range xff {
		req.Header.Add("X-Forwarded-For", v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s over unix socket: %v", method, path, err)
	}
	defer resp.Body.Close() //nolint:errcheck // test cleanup
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, b
}

func probeClientIP(t *testing.T, client *http.Client, xff ...string) clientIPProbe {
	t.Helper()
	status, body := proxied(t, client, http.MethodGet, "/test/client-ip", xff, "", "")
	if status != http.StatusOK {
		t.Fatalf("probe: status %d: %s", status, body)
	}
	var p clientIPProbe
	if err := json.Unmarshal(body, &p); err != nil {
		t.Fatalf("probe: %v: %s", err, body)
	}
	return p
}

// Over a Unix socket the peer is the reverse proxy, so the client is the
// right-most X-Forwarded-For entry that isn't a proxy address, as echo's rule
// picks it behind a proxy on a private TCP address. Without a usable header
// there is no client IP.
func TestUnixSocketClientIP(t *testing.T) {
	s := newServerFromArgs(t, "dev")
	addClientIPProbe(s)
	client := serveOnUnixSocket(t, s)

	for _, tc := range []struct {
		name string
		xff  []string
		want string
	}{
		{"proxy appended the client", []string{"203.0.113.7"}, "203.0.113.7"},
		{"spoofed left-most entry", []string{"198.51.100.1, 203.0.113.7"}, "203.0.113.7"},
		{"spoofed entries on separate lines", []string{"198.51.100.1", "198.51.100.2, 203.0.113.7"}, "203.0.113.7"},
		{"internal hop after the client", []string{"198.51.100.1, 203.0.113.7, 10.0.0.2, 127.0.0.1"}, "203.0.113.7"},
		{"ipv6 client", []string{"2001:db8::1"}, "2001:db8::1"},
		{"bracketed ipv6 client", []string{"198.51.100.1, [2001:DB8::2]"}, "2001:db8::2"},
		{"client on the private network", []string{"192.168.1.5"}, "192.168.1.5"},
		{"unparseable entry", []string{"203.0.113.7, not-an-ip, 10.0.0.2"}, ""},
		{"empty header", []string{""}, ""},
		{"no header", nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := probeClientIP(t, client, tc.xff...)
			if got.IP != tc.want {
				t.Errorf("client IP with X-Forwarded-For %q = %q, want %q (RemoteAddr %q)", tc.xff, got.IP, tc.want, got.RemoteAddr)
			}
		})
	}
}

// The lockout from the review: behind a Unix socket, one client's failed
// sign-ins must not lock everyone else out of that account, and the client
// can't escape its own limit by prepending made-up X-Forwarded-For entries.
func TestUnixSocketLoginLimitPerClient(t *testing.T) {
	s := newServerFromArgs(t, "dev")
	acct := s.createTestAccount(t, "unix-socket-limit.pds.test")
	client := serveOnUnixSocket(t, s)
	signIn := func(xff, password string) int {
		body, _ := json.Marshal(map[string]string{"identifier": acct.Handle, "password": password})
		status, _ := proxied(t, client, http.MethodPost, "/xrpc/com.atproto.server.createSession", []string{xff}, "application/json", string(body))
		return status
	}

	const attacker, owner = "203.0.113.7", "203.0.113.9"
	for i := range loginLimits[0].limit {
		// The proxy appends the address it saw; whatever the client sent
		// comes first and changes on every attempt.
		xff := fmt.Sprintf("198.51.100.%d, %s", i, attacker)
		if code := signIn(xff, "wrong-password"); code == http.StatusTooManyRequests {
			t.Fatalf("attempt %d limited early", i+1)
		}
	}
	if code := signIn("198.51.100.200, "+attacker, "wrong-password"); code != http.StatusTooManyRequests {
		t.Errorf("attacker over the limit with a fresh spoofed entry: %d, want 429", code)
	}
	if code := signIn(owner, acct.Password); code != http.StatusOK {
		t.Errorf("account owner from another address after the attacker's lockout: %d, want 200", code)
	}
}

// Pushed authorization requests are limited per client, so one client can't
// use up the 30 a minute and block OAuth sign-in for every other.
func TestUnixSocketOAuthParLimitPerClient(t *testing.T) {
	s := newServerFromArgs(t, "dev")
	client := serveOnUnixSocket(t, s)
	par := func(xff string) int {
		status, _ := proxied(t, client, http.MethodPost, "/oauth/par", []string{xff}, "application/x-www-form-urlencoded", "")
		return status
	}

	for i := range oauthEndpointLimits["par"] {
		if code := par("203.0.113.7"); code == http.StatusTooManyRequests {
			t.Fatalf("request %d limited early", i+1)
		}
	}
	if code := par("203.0.113.7"); code != http.StatusTooManyRequests {
		t.Errorf("client over the PAR limit: %d, want 429", code)
	}
	if code := par("203.0.113.9"); code == http.StatusTooManyRequests {
		t.Errorf("another client after the first used up its PAR limit: %d, want it allowed", code)
	}
}

// lockedBuffer is a bytes.Buffer safe to log into from server goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// An operator learns, once, that requests are reaching the socket without
// X-Forwarded-For and so share one rate-limit key.
func TestUnixSocketWarnsOnceWithoutClientIP(t *testing.T) {
	var logs lockedBuffer
	s := newServerFromArgsWithLogger(t, "dev", slog.New(slog.NewTextHandler(&logs, nil)))
	addClientIPProbe(s)
	client := serveOnUnixSocket(t, s)

	probeClientIP(t, client, "203.0.113.7")
	if strings.Contains(logs.String(), unixSocketNoClientIPWarning) {
		t.Fatalf("warned for a request with a usable X-Forwarded-For:\n%s", logs.String())
	}
	probeClientIP(t, client)
	probeClientIP(t, client)
	probeClientIP(t, client, "not-an-ip")
	if n := strings.Count(logs.String(), unixSocketNoClientIPWarning); n != 1 {
		t.Fatalf("warning logged %d times, want once:\n%s", n, logs.String())
	}
}
