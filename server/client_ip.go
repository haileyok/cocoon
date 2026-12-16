package server

import (
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/labstack/echo/v4"
)

// unixSocketNoClientIPWarning is logged the first time a request reaches a
// Unix socket listener without a client address the proxy vouched for.
const unixSocketNoClientIPWarning = "request on the unix socket has no usable X-Forwarded-For, so it has no client IP; all such requests share one key in every per-IP rate limit until the reverse proxy sets the header"

// newClientIPExtractor returns the IP extractor for cocoon's echo, which
// every per-IP rate limit, the request log and the IP recorded for an OAuth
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
func newClientIPExtractor(logger *slog.Logger) echo.IPExtractor {
	overTCP := echo.ExtractIPFromXFFHeader()
	var warnOnce sync.Once
	return func(req *http.Request) string {
		if !viaUnixSocket(req) {
			return overTCP(req)
		}
		ip, ok := unixSocketClientIP(req.Header)
		if !ok {
			warnOnce.Do(func() { logger.Warn(unixSocketNoClientIPWarning) })
		}
		return ip
	}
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
