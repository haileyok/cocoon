package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
)

// serveOnUnixSocket serves s as Serve does for a "unix:" address: the
// listener from serveListener, and the http.Server and echo that New built,
// with its IP extractor and middleware. It returns a client that dials the
// socket, so the test plays the reverse proxy in front of it.
func serveOnUnixSocket(t *testing.T, s *Server) *http.Client {
	t.Helper()
	return serveHTTPOnUnixSocket(t, s.httpd)
}

func serveHTTPOnUnixSocket(t *testing.T, srv *http.Server) *http.Client {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cocoon.sock")
	ln, err := serveListener(t.Context(), "unix:"+path)
	if err != nil {
		t.Fatalf("listen on unix socket: %v", err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return unixHTTPClient(path)
}

type clientIPProbe struct {
	IP         string `json:"ip"`
	RemoteAddr string `json:"remote_addr"`
}

// addClientIPProbe adds a route reporting the client IP echo extracts, which
// is what every rate limit keys on.
func addClientIPProbe(s *Server) {
	addClientIPProbeTo(s.echo)
}

func addClientIPProbeTo(e *echo.Echo) {
	e.GET("/test/client-ip", func(c echo.Context) error {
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
// use up the limit and block OAuth sign-in for every other.
func TestUnixSocketOAuthParLimitPerClient(t *testing.T) {
	setLimit(t, &parAddressLimit, 30)
	s := newServerFromArgs(t, "dev")
	client := serveOnUnixSocket(t, s)
	par := func(xff string) int {
		status, _ := proxied(t, client, http.MethodPost, "/oauth/par", []string{xff}, "application/x-www-form-urlencoded", "")
		return status
	}

	for i := range parAddressLimit.limit {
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

// logRecord is one line of a slog JSON log.
type logRecord struct {
	Msg      string `json:"msg"`
	Reason   string `json:"reason"`
	Requests int    `json:"requests"`
}

func logRecords(t *testing.T, logs string) []logRecord {
	t.Helper()
	var out []logRecord
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		if line == "" {
			continue
		}
		var r logRecord
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		out = append(out, r)
	}
	return out
}

// noClientIPWarningsIn returns the warnings about requests without a client
// IP, as "reason requests=N".
func noClientIPWarningsIn(t *testing.T, logs string) []string {
	t.Helper()
	var out []string
	for _, r := range logRecords(t, logs) {
		for reason, msg := range noClientIPWarnings {
			if r.Msg != msg {
				continue
			}
			if r.Reason != reason {
				t.Errorf("warning %q has reason %q, want %q", r.Msg, r.Reason, reason)
			}
			out = append(out, fmt.Sprintf("%s requests=%d", r.Reason, r.Requests))
		}
	}
	return out
}

// Each request on the socket without a client IP is counted once, by reason,
// although RealIP runs for it more than once (here in the handler and the
// request log); requests with one are not counted.
func TestUnixSocketCountsRequestsWithoutClientIP(t *testing.T) {
	var logs lockedBuffer
	s := newServerFromArgsWithLogger(t, "dev", slog.New(slog.NewJSONHandler(&logs, nil)))
	addClientIPProbe(s)
	client := serveOnUnixSocket(t, s)
	absent0, unusable0 := noClientIPCounts()

	probeClientIP(t, client, "203.0.113.7")
	probeClientIP(t, client)
	if status, body := proxied(t, client, http.MethodGet, "/xrpc/_health", nil, "", ""); status != http.StatusOK {
		t.Fatalf("health check: %d %s", status, body)
	}
	probeClientIP(t, client, "203.0.113.7, not-an-ip, 10.0.0.2")
	// An unusable entry left of the client doesn't matter.
	if got := probeClientIP(t, client, "not-an-ip, 203.0.113.7"); got.IP != "203.0.113.7" {
		t.Fatalf("client IP behind junk = %q, want 203.0.113.7", got.IP)
	}

	absent, unusable := noClientIPCounts()
	if absent-absent0 != 2 || unusable-unusable0 != 1 {
		t.Errorf("counted %v requests without X-Forwarded-For and %v with an unusable one, want 2 and 1", absent-absent0, unusable-unusable0)
	}
	want := []string{"header_absent requests=1", "header_unusable requests=1"}
	if got := noClientIPWarningsIn(t, logs.String()); !slices.Equal(got, want) {
		t.Errorf("warnings = %q, want %q", got, want)
	}
}

// testClock is a clock a test sets, safe to read from server goroutines.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Set(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now
}

// The warnings come at most once per interval for each reason, each with the
// number of requests since the last one. A health check at boot doesn't use
// up the warning: the same cause warns again once the interval has passed,
// and a broken proxy header warns at once.
func TestUnixSocketNoClientIPWarningRepeats(t *testing.T) {
	var logs lockedBuffer
	x := newClientIPExtractor(slog.New(slog.NewJSONHandler(&logs, nil)))
	var clock testClock
	x.now = clock.Now
	e := echo.New()
	e.IPExtractor = x.extract
	e.Pre(x.countMissing)
	addClientIPProbeTo(e)
	client := serveHTTPOnUnixSocket(t, &http.Server{Handler: e})
	absent0, unusable0 := noClientIPCounts()

	start := time.Unix(1_000_000, 0)
	at := func(d time.Duration, xff ...string) {
		t.Helper()
		clock.Set(start.Add(d))
		probeClientIP(t, client, xff...)
	}
	at(0)                                          // a health check at boot: warns
	at(time.Minute)                                // within the interval
	at(2 * time.Minute)                            // within the interval
	at(3*time.Minute, "203.0.113.7, junk")         // a proxy problem: warns at once
	at(4*time.Minute, "junk")                      // within its interval
	at(5*time.Minute, "203.0.113.9")               // has a client IP
	at(noClientIPWarnInterval)                     // warns again, for 3 requests
	at(noClientIPWarnInterval + time.Second)       // within the new interval
	at(12*time.Minute+59*time.Second, "junk")      // 9m59s after its last warning
	at(13*time.Minute, "junk, 10.0.0.1")           // warns again, for 3 requests
	at(13*time.Minute+time.Second, "198.51.100.1") // has a client IP

	want := []string{
		"header_absent requests=1",
		"header_unusable requests=1",
		"header_absent requests=3",
		"header_unusable requests=3",
	}
	if got := noClientIPWarningsIn(t, logs.String()); !slices.Equal(got, want) {
		t.Errorf("warnings = %q, want %q", got, want)
	}
	absent, unusable := noClientIPCounts()
	if absent-absent0 != 5 || unusable-unusable0 != 4 {
		t.Errorf("counted %v requests without X-Forwarded-For and %v with an unusable one, want 5 and 4", absent-absent0, unusable-unusable0)
	}
}

// Listening on a Unix socket logs, at startup, that whatever connects is
// trusted as a proxy; listening on TCP doesn't.
func TestServeWarnsThatUnixSocketPeersAreTrusted(t *testing.T) {
	for _, unix := range []bool{false, true} {
		t.Run(fmt.Sprintf("unix=%t", unix), func(t *testing.T) {
			var logs lockedBuffer
			s := newTestServer(t)
			s.logger = slog.New(slog.NewJSONHandler(&logs, nil))
			s.echo = echo.New()
			addr := reserveTCPAddr(t)
			url := "http://" + addr + "/xrpc/_health"
			var client *http.Client
			if unix {
				path := filepath.Join(t.TempDir(), "cocoon.sock")
				addr, url, client = "unix:"+path, "http://unix/xrpc/_health", unixHTTPClient(path)
			}
			s.httpd = &http.Server{Addr: addr, Handler: s.echo}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- s.Serve(ctx) }()
			waitForStatus(t, url, client)
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("Serve: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Serve did not shut down")
			}

			n := 0
			for _, r := range logRecords(t, logs.String()) {
				if r.Msg == unixSocketTrustWarning {
					n++
				}
			}
			if want := map[bool]int{false: 0, true: 1}[unix]; n != want {
				t.Fatalf("trust warning logged %d times, want %d:\n%s", n, want, logs.String())
			}
		})
	}
}
