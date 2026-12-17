package server

import (
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/haileyok/cocoon/metrics"
	"github.com/labstack/echo/v4"
)

// unixSocketTrustWarning is logged at startup when cocoon listens on a Unix
// socket.
const unixSocketTrustWarning = "whatever connects to the unix socket is trusted as a reverse proxy, and client IPs are taken from its X-Forwarded-For; the proxy must set the header or append to it, since one that passes a client's header through lets each request choose its client IP and evade the per-IP rate limits"

// Why a request on a Unix socket has no client IP: the reason label of
// metrics.UnixSocketNoClientIP.
const (
	noClientIPHeaderAbsent   = "header_absent"
	noClientIPHeaderUnusable = "header_unusable"
)

// noClientIPWarnings are the warnings for each reason. A request without the
// header is usually a health check; one with an unusable entry comes from a
// proxy setup that needs fixing.
var noClientIPWarnings = map[string]string{
	noClientIPHeaderAbsent:   "requests reached the unix socket without X-Forwarded-For, so they have no client IP and share one key in every per-IP rate limit; a health check that connects to the socket itself does this, the reverse proxy must not",
	noClientIPHeaderUnusable: "requests reached the unix socket with an X-Forwarded-For entry that isn't an IP address where the client should be, so they have no client IP and share one key in every per-IP rate limit; check what the reverse proxy sends",
}

// noClientIPWarnInterval is the least time between two warnings with the
// same reason.
const noClientIPWarnInterval = 10 * time.Minute

// clientIPExtractor finds the client IP for cocoon's echo, which every
// per-IP rate limit, the request log and the IP recorded for an OAuth
// sign-in read through RealIP.
//
// Over TCP it is echo.ExtractIPFromXFFHeader(): X-Forwarded-For is believed
// only from a peer on a loopback, link-local or private address, and the
// client is the right-most entry that isn't one. Without an extractor echo
// believes those headers from anyone, and IP-keyed limits could be dodged by
// sending a new one each time.
//
// A Unix socket peer has no IP address (RemoteAddr is "@" on Linux), so
// echo's extractor can't see that it is a proxy and returns "" even when the
// proxy sent X-Forwarded-For, which puts every client in one rate-limit
// bucket. Only processes the socket's file permissions admit can connect, so
// that peer is trusted as a proxy and the same rule is applied to the header
// alone; see unixSocketClientIP.
type clientIPExtractor struct {
	overTCP echo.IPExtractor
	logger  *slog.Logger
	now     func() time.Time // nil means time.Now

	mu       sync.Mutex
	warnings map[string]*noClientIPWarning // by reason
}

// noClientIPWarning tracks the warnings for one reason.
type noClientIPWarning struct {
	last  time.Time // when one was last logged; zero if never
	count int       // requests since then
}

func newClientIPExtractor(logger *slog.Logger) *clientIPExtractor {
	return &clientIPExtractor{
		overTCP: echo.ExtractIPFromXFFHeader(),
		logger:  logger,
		warnings: map[string]*noClientIPWarning{
			noClientIPHeaderAbsent:   {},
			noClientIPHeaderUnusable: {},
		},
	}
}

// extract is the echo.IPExtractor. It can run several times for one request,
// so it only computes; countMissing does the counting.
func (x *clientIPExtractor) extract(req *http.Request) string {
	if !viaUnixSocket(req) {
		return x.overTCP(req)
	}
	ip, _ := unixSocketClientIP(req.Header)
	return ip
}

// countMissing is echo Pre middleware that counts each request on a Unix
// socket that has no client IP in metrics.UnixSocketNoClientIP, and logs a
// warning for it unless one with the same reason was logged in the last
// noClientIPWarnInterval. Each warning carries the number of such requests
// since the last one with its reason, or since startup.
func (x *clientIPExtractor) countMissing(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		req := c.Request()
		if viaUnixSocket(req) {
			if _, ok := unixSocketClientIP(req.Header); !ok {
				reason := noClientIPHeaderUnusable
				if len(req.Header[echo.HeaderXForwardedFor]) == 0 {
					reason = noClientIPHeaderAbsent
				}
				metrics.UnixSocketNoClientIP.WithLabelValues(reason).Inc()
				x.warnNoClientIP(reason)
			}
		}
		return next(c)
	}
}

func (x *clientIPExtractor) warnNoClientIP(reason string) {
	now := time.Now()
	if x.now != nil {
		now = x.now()
	}
	x.mu.Lock()
	w := x.warnings[reason]
	w.count++
	if !w.last.IsZero() && now.Sub(w.last) < noClientIPWarnInterval {
		x.mu.Unlock()
		return
	}
	n := w.count
	w.last, w.count = now, 0
	x.mu.Unlock()
	x.logger.Warn(noClientIPWarnings[reason], "reason", reason, "requests", n)
}

// viaUnixSocket reports whether req arrived on a Unix socket listener.
// net/http records each connection's local address in the request context.
func viaUnixSocket(req *http.Request) bool {
	_, ok := req.Context().Value(http.LocalAddrContextKey).(*net.UnixAddr)
	return ok
}

// unixSocketClientIP is echo.ExtractIPFromXFFHeader's rule for a request whose
// peer is a trusted proxy without an address: reading X-Forwarded-For from the
// right, the client is the first entry that isn't loopback, link-local or
// private, or the left-most entry if all of them are. Where echo would fall
// back to the peer's address (no header, or an entry that doesn't parse),
// there is none: it returns "" and false.
func unixSocketClientIP(h http.Header) (string, bool) {
	xffs := h[echo.HeaderXForwardedFor]
	if len(xffs) == 0 {
		return "", false
	}
	ips := strings.Split(strings.Join(xffs, ","), ",")
	for i := len(ips) - 1; i >= 0; i-- {
		ips[i] = strings.TrimSpace(ips[i])
		ips[i] = strings.TrimPrefix(ips[i], "[")
		ips[i] = strings.TrimSuffix(ips[i], "]")
		ip := net.ParseIP(ips[i])
		if ip == nil {
			return "", false
		}
		if !trustedProxyIP(ip) {
			return ip.String(), true
		}
	}
	return ips[0], true
}

// trustedProxyIP is echo's default trust: loopback, link-local unicast and
// private addresses are proxies.
func trustedProxyIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsPrivate()
}
