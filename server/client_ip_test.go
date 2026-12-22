package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/metrics"
	"github.com/labstack/echo/v4"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// Peer addresses as net/http reports them: public, every kind echo trusts,
// IPv4-mapped, without a port, a Unix socket's "@" and "", and junk.
var clientIPRemoteAddrs = []string{
	"203.0.113.7:4000", "198.51.100.1:1", "[2001:db8::1]:443", "[::ffff:203.0.113.7]:1",
	"127.0.0.1:1234", "127.9.9.9:1", "[::1]:1", "10.0.0.2:80", "172.16.0.1:1", "192.168.1.1:1",
	"169.254.1.1:1", "[fe80::1]:1", "[fe80::1%eth0]:1", "[fc00::1]:1", "[::ffff:10.0.0.1]:1",
	"203.0.113.7", "10.0.0.2", "::1", "2001:db8::1", "@", "", "garbage", "garbage:80", "[::1]",
}

// X-Forwarded-For header lines: absent, empty, spoofed, internal hops,
// IPv6 with and without brackets, unparseable entries, ports and spacing.
var clientIPXFFs = [][]string{
	nil,
	{""},
	{" "},
	{","},
	{"203.0.113.7"},
	{"198.51.100.1, 203.0.113.7"},
	{"198.51.100.1", "203.0.113.7"},
	{"198.51.100.1", "", "203.0.113.7"},
	{"203.0.113.7, 10.0.0.2"},
	{"203.0.113.7, 10.0.0.2, 127.0.0.1, 169.254.0.1, fd00::1"},
	{"10.0.0.1"},
	{"10.0.0.1, 127.0.0.1"},
	{"10.0.0.1", "192.168.0.1"},
	{" 10.0.0.1 , 192.168.0.1 "},
	{"2001:db8::1"},
	{"[2001:db8::1]"},
	{"[2001:DB8::1]"},
	{"198.51.100.1, [2001:db8::2], [::1]"},
	{"::ffff:10.0.0.1"},
	{"::ffff:203.0.113.7"},
	{"fe80::1"},
	{"fe80::1%eth0"},
	{"fc00::1, 2001:db8::5"},
	{"not-an-ip"},
	{"unknown"},
	{"203.0.113.7, not-an-ip"},
	{"not-an-ip, 203.0.113.7"},
	{"not-an-ip, 10.0.0.1"},
	{"203.0.113.7,"},
	{",203.0.113.7"},
	{"203.0.113.7:4000"},
	{"[203.0.113.7]"},
	{" [ 10.0.0.1 ] "},
	{"0.0.0.0"},
	{"255.255.255.255"},
	{"100.64.0.1"},
	{"010.0.0.1"},
	{"1.2.3.4, 5.6.7.8, 9.10.11.12"},
}

// clientIPXFFTokens are what randomXFF builds header entries from.
var clientIPXFFTokens = []string{
	"203.0.113.7", "198.51.100.1", "8.8.8.8", "2001:db8::1", "[2001:db8::2]", "[2001:DB8::3]",
	"::ffff:203.0.113.9", "127.0.0.1", "10.0.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254",
	"::1", "[::1]", "fe80::1", "fd12:3456::1", "::ffff:10.0.0.1", "100.64.0.1", "0.0.0.0",
	"", " ", "garbage", "unknown", "1.2.3", "203.0.113.7:80", "[10.0.0.1", "10.0.0.1]", "[]",
}

// randomXFF returns zero to three X-Forwarded-For lines of zero to four
// entries each, with random spacing.
func randomXFF(r *rand.Rand) []string {
	var lines []string
	for range r.IntN(4) {
		var entries []string
		for range r.IntN(5) {
			tok := clientIPXFFTokens[r.IntN(len(clientIPXFFTokens))]
			entries = append(entries, strings.Repeat(" ", r.IntN(2))+tok+strings.Repeat(" ", r.IntN(2)))
		}
		lines = append(lines, strings.Join(entries, ","))
	}
	return lines
}

func clientIPRequest(ctx context.Context, remoteAddr string, xff []string) *http.Request {
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
	req.RemoteAddr = remoteAddr
	for _, v := range xff {
		req.Header.Add(echo.HeaderXForwardedFor, v)
	}
	return req
}

// noClientIPCounts reads metrics.UnixSocketNoClientIP for both reasons.
func noClientIPCounts() (absent, unusable float64) {
	return testutil.ToFloat64(metrics.UnixSocketNoClientIP.WithLabelValues(noClientIPHeaderAbsent)),
		testutil.ToFloat64(metrics.UnixSocketNoClientIP.WithLabelValues(noClientIPHeaderUnusable))
}

// Over TCP, and for requests with no listener recorded at all (as handler
// tests build them), the extractor returns exactly what
// echo.ExtractIPFromXFFHeader() did before Unix sockets were handled, and
// nothing is counted or logged.
func TestClientIPExtractorMatchesEchoOverTCP(t *testing.T) {
	var logs lockedBuffer
	before := echo.ExtractIPFromXFFHeader()
	x := newClientIPExtractor(slog.New(slog.NewTextHandler(&logs, nil)))
	after := x.extract
	counted := x.countMissing(func(echo.Context) error { return nil })
	e := echo.New()
	absent0, unusable0 := noClientIPCounts()

	contexts := map[string]context.Context{
		"no listener":   context.Background(),
		"tcp listener":  context.WithValue(context.Background(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080}),
		"tcp6 listener": context.WithValue(context.Background(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv6unspecified, Port: 8080}),
	}
	compared := 0
	check := func(ctxName string, ctx context.Context, remoteAddr string, xff []string) {
		t.Helper()
		want := before(clientIPRequest(ctx, remoteAddr, xff))
		got := after(clientIPRequest(ctx, remoteAddr, xff))
		if got != want {
			t.Errorf("%s, RemoteAddr %q, X-Forwarded-For %q: got %q, echo.ExtractIPFromXFFHeader gives %q", ctxName, remoteAddr, xff, got, want)
		}
		if err := counted(e.NewContext(clientIPRequest(ctx, remoteAddr, xff), httptest.NewRecorder())); err != nil {
			t.Fatal(err)
		}
		compared++
	}

	for ctxName, ctx := range contexts {
		for _, remoteAddr := range clientIPRemoteAddrs {
			for _, xff := range clientIPXFFs {
				check(ctxName, ctx, remoteAddr, xff)
			}
		}
		r := rand.New(rand.NewPCG(1, 2))
		for range 20_000 {
			check(ctxName, ctx, clientIPRemoteAddrs[r.IntN(len(clientIPRemoteAddrs))], randomXFF(r))
		}
	}
	t.Logf("compared %d requests", compared)
	if logs.String() != "" {
		t.Errorf("logged over TCP:\n%s", logs.String())
	}
	if absent, unusable := noClientIPCounts(); absent != absent0 || unusable != unusable0 {
		t.Errorf("counted %v requests without X-Forwarded-For and %v with an unusable one over TCP, want none", absent-absent0, unusable-unusable0)
	}
}

// The Unix socket rule is echo's rule with the peer a trusted proxy that has
// no address: wherever echo, behind a loopback peer, would answer with that
// peer's address, the socket has no client IP.
func TestUnixSocketClientIPIsEchoRuleBehindTrustedPeer(t *testing.T) {
	// A loopback address none of the X-Forwarded-For values contain, so
	// echo returning it can only mean it fell back to the peer.
	const peer = "127.31.41.59"
	echoRule := echo.ExtractIPFromXFFHeader()
	compared := 0
	check := func(xff []string) {
		t.Helper()
		want, wantOK := echoRule(clientIPRequest(context.Background(), peer+":1", xff)), true
		if want == peer {
			want, wantOK = "", false
		}
		got, ok := unixSocketClientIP(clientIPRequest(context.Background(), "@", xff).Header)
		if got != want || ok != wantOK {
			t.Errorf("X-Forwarded-For %q: got (%q, %t), want (%q, %t)", xff, got, ok, want, wantOK)
		}
		compared++
	}
	for _, xff := range clientIPXFFs {
		check(xff)
	}
	r := rand.New(rand.NewPCG(3, 4))
	for range 20_000 {
		check(randomXFF(r))
	}
	t.Logf("compared %d headers", compared)
}

// A request on a Unix socket listener takes the socket rule whatever its
// RemoteAddr says; anything else keeps echo's.
func TestClientIPExtractorUnixSocketDetection(t *testing.T) {
	extract := newClientIPExtractor(slog.New(slog.DiscardHandler)).extract
	onSocket := context.WithValue(context.Background(), http.LocalAddrContextKey, &net.UnixAddr{Name: "/run/cocoon/cocoon.sock", Net: "unix"})
	for _, remoteAddr := range []string{"@", "", "10.0.0.2:4000"} {
		if got := extract(clientIPRequest(onSocket, remoteAddr, []string{"198.51.100.1, 203.0.113.7"})); got != "203.0.113.7" {
			t.Errorf("unix socket, RemoteAddr %q: got %q, want 203.0.113.7", remoteAddr, got)
		}
	}
	// Without the listener in the context, "@" is not taken for a socket.
	if got := extract(clientIPRequest(context.Background(), "@", []string{"203.0.113.7"})); got != "" {
		t.Errorf("RemoteAddr \"@\" with no listener: got %q, want echo's \"\"", got)
	}
}

// The same holds for the production setup on a real TCP listener: the client
// IP every handler sees is what echo.ExtractIPFromXFFHeader() makes of the
// request.
func TestClientIPOverTCPListenerMatchesEcho(t *testing.T) {
	s := newServerFromArgs(t, "dev")
	reference := echo.ExtractIPFromXFFHeader()
	type result struct {
		Got, Echo, Listener string
	}
	s.echo.GET("/test/client-ip-tcp", func(c echo.Context) error {
		local, _ := c.Request().Context().Value(http.LocalAddrContextKey).(net.Addr)
		return c.JSON(http.StatusOK, result{Got: c.RealIP(), Echo: reference(c.Request()), Listener: local.Network()})
	})
	ln, err := serveListener(t.Context(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.httpd.Serve(ln) }()
	t.Cleanup(func() { _ = s.httpd.Close() })

	for _, xff := range clientIPXFFs {
		req, err := http.NewRequest(http.MethodGet, "http://"+ln.Addr().String()+"/test/client-ip-tcp", nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range xff {
			req.Header.Add(echo.HeaderXForwardedFor, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close() //nolint:errcheck // test cleanup
		if err != nil {
			t.Fatal(err)
		}
		var res result
		if err := json.Unmarshal(body, &res); err != nil {
			t.Fatalf("X-Forwarded-For %q: %v: %s", xff, err, body)
		}
		if res.Listener != "tcp" {
			t.Fatalf("listener network %q, want tcp", res.Listener)
		}
		if res.Got != res.Echo {
			t.Errorf("X-Forwarded-For %q over TCP: client IP %q, echo.ExtractIPFromXFFHeader gives %q", xff, res.Got, res.Echo)
		}
	}
}

// What the README says about proxies that connect over TCP.
func TestClientIPOverTCP(t *testing.T) {
	x := newClientIPExtractor(slog.New(slog.DiscardHandler))
	for _, tc := range []struct{ what, peer, header, want string }{
		{"a proxy on a private address", "10.0.0.1", "203.0.113.7", "203.0.113.7"},
		{"one on a public address", "198.51.100.1", "203.0.113.7", "198.51.100.1"},
		{"one that connects over Tailscale", "100.64.0.1", "203.0.113.7", "100.64.0.1"},
		{"one behind a CDN", "10.0.0.1", "203.0.113.7, 198.51.100.9", "198.51.100.9"},
		{"one behind a CDN that puts the client last", "10.0.0.1", "203.0.113.7, 203.0.113.7", "203.0.113.7"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = net.JoinHostPort(tc.peer, "1234")
		r.Header.Set("X-Forwarded-For", tc.header)
		if got := x.extract(r); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.what, got, tc.want)
		}
	}
}
