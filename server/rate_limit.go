package server

import (
	"container/list"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/labstack/echo/v4"
)

// Password sign-in limits, as in the reference PDS's createSession: per
// identifier and client IP, 30 attempts every five minutes and 300 a day.
var loginLimits = []struct {
	window time.Duration
	limit  int
}{
	{5 * time.Minute, 30},
	{24 * time.Hour, 300},
}

// windowLimiter counts events per key in fixed windows. The zero value is
// ready to use.
type windowLimiter struct {
	mu        sync.Mutex
	windows   map[string]*list.Element // of *limitWindow
	order     *list.List               // front: most recently charged
	lastSweep time.Time
}

type limitWindow struct {
	key   string
	start time.Time
	n     int
}

// take records one event for key unless the key has reached limit in its
// current window, in which case it reports false.
func (l *windowLimiter) take(key string, window time.Duration, limit int, now time.Time) bool {
	return l.takeCapped(key, window, limit, 0, now)
}

// takeCapped is take with at most maxKeys keys tracked (0 for no cap). It
// never refuses a key for want of room: at the cap it drops keys whose window
// has finished, least recently charged first, and if none has, it evicts the
// least recently charged key. Eviction only resets that key's count, so the
// cap bounds memory without turning a flood of addresses into a refusal of
// everyone else.
func (l *windowLimiter) takeCapped(key string, window time.Duration, limit, maxKeys int, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.windows == nil {
		l.windows = map[string]*list.Element{}
		l.order = list.New()
	}
	// Drop finished windows now and then so the map tracks only recent keys.
	if now.Sub(l.lastSweep) >= window {
		for k, el := range l.windows {
			if now.Sub(el.Value.(*limitWindow).start) >= window {
				l.order.Remove(el)
				delete(l.windows, k)
			}
		}
		l.lastSweep = now
	}
	el := l.windows[key]
	if el == nil {
		if maxKeys > 0 && len(l.windows) >= maxKeys {
			// Finished windows first; each key is dropped once, so this is
			// amortised O(1).
			for back := l.order.Back(); back != nil && now.Sub(back.Value.(*limitWindow).start) >= window; back = l.order.Back() {
				l.evict(back)
			}
			if len(l.windows) >= maxKeys {
				l.evict(l.order.Back())
			}
		}
		el = l.order.PushFront(&limitWindow{key: key, start: now})
		l.windows[key] = el
	} else {
		l.order.MoveToFront(el)
	}
	w := el.Value.(*limitWindow)
	if now.Sub(w.start) >= window {
		w.start, w.n = now, 0
	}
	if w.n >= limit {
		return false
	}
	w.n++
	return true
}

func (l *windowLimiter) evict(el *list.Element) {
	l.order.Remove(el)
	delete(l.windows, el.Value.(*limitWindow).key)
}

// loginLimiter applies loginLimits, one windowLimiter per window.
type loginLimiter struct {
	windows [2]windowLimiter
}

// allow records one password attempt for identifier from the request's
// client IP, and reports whether it is within the limits.
func (l *loginLimiter) allow(e echo.Context, identifier string) bool {
	key := strings.ToLower(strings.TrimSpace(identifier)) + "-" + clientAddressKey(e.RealIP())
	now := time.Now()
	ok := true
	for i, lim := range loginLimits {
		// Count the attempt in every window, even once one refuses it.
		if !l.windows[i].take(key, lim.window, lim.limit, now) {
			ok = false
		}
	}
	return ok
}

// deleteAccount is limited per client IP as in the reference PDS: 50 calls
// every five minutes.
const (
	deleteAccountWindow = 5 * time.Minute
	deleteAccountLimit  = 50
)

// allowDeleteAccount records one deleteAccount call from the request's client
// IP and reports whether it is within the limit.
func (s *Server) allowDeleteAccount(e echo.Context) bool {
	return s.deleteAccountLimits.take(e.RealIP(), deleteAccountWindow, deleteAccountLimit, time.Now())
}

// Space notification limits, as in the reference PDS's notifyRepoUpdate and
// notifyCredentialsRevoked: per service-auth issuer, 1500 an hour and 10000 a
// day. The endpoints take no session, and a revocation writes up to 100 rows.
var spaceNotifyLimits = [2]struct {
	window time.Duration
	limit  int
}{
	{time.Hour, 1500},
	{24 * time.Hour, 10000},
}

// spaceNotifyLimiter applies spaceNotifyLimits to one endpoint. Each endpoint
// has its own, as the reference's route limits are per method.
type spaceNotifyLimiter struct {
	windows [2]windowLimiter
}

// allow records one notification from iss and reports whether it is within
// the limits.
func (l *spaceNotifyLimiter) allow(iss string, now time.Time) bool {
	key := spaceNotifyKey(iss)
	ok := true
	for i, lim := range spaceNotifyLimits {
		if !l.windows[i].take(key, lim.window, lim.limit, now) {
			ok = false
		}
	}
	return ok
}

// spaceNotifyKey is the budget an issuer draws on: its bare DID, lowercased.
// verifyServiceAuth accepts any #fragment on iss, and a did:web host is
// case-insensitive, so keying on the raw iss would give one signer a fresh
// budget, and a new map entry, per variant.
func spaceNotifyKey(iss string) string {
	did, _, _ := strings.Cut(iss, "#")
	return strings.ToLower(did)
}

func errRateLimited() *xrpcError {
	return &xrpcError{Status: http.StatusTooManyRequests, Name: "RateLimitExceeded", Message: "Rate Limit Exceeded"}
}

func rateLimitExceeded(e echo.Context) error {
	return e.JSON(429, map[string]string{"error": "RateLimitExceeded", "message": "Rate Limit Exceeded"})
}

// OAuth endpoint limits, per client IP per oauthLimitWindow. A sign-in takes
// one or two pushed requests and token calls (a use_dpop_nonce retry doubles
// each), and a session refreshes about once per access-token lifetime, so
// real clients use a small fraction of these even several to an address.
// They bound how fast one address can add entries to the OAuth DPoP and
// client assertion replay caches.
const oauthLimitWindow = time.Minute

// oauthLimiterMaxKeys caps the addresses (IPv4) and /64s (IPv6) the OAuth
// limiter tracks, about 100 bytes each. At the cap the least recently charged
// key is evicted rather than a new address refused: a single /48 holds 65k
// /64s, so failing closed would let one host refuse every address it had not
// seen recently. Eviction can reset a flooding address's own count, but only
// after it has pushed out the whole cap of other keys.
const oauthLimiterMaxKeys = 100_000

var oauthEndpointLimits = map[string]int{
	"par":    30,
	"token":  60,
	"revoke": 30,
}

// oauthRateLimit limits requests to an OAuth endpoint per client IP.
func (s *Server) oauthRateLimit(endpoint string) echo.MiddlewareFunc {
	limit, ok := oauthEndpointLimits[endpoint]
	if !ok {
		panic("no OAuth rate limit for " + endpoint)
	}
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(e echo.Context) error {
			if !s.oauthLimits.takeCapped(endpoint+"-"+clientAddressKey(e.RealIP()), oauthLimitWindow, limit, oauthLimiterMaxKeys, time.Now()) {
				e.Response().Header().Set("Retry-After", "60")
				return rateLimitExceeded(e)
			}
			return next(e)
		}
	}
}

// clientAddressKey is the rate-limit key for a client address: an IPv4
// address as is, an IPv6 address by its /64, since a single host or site is
// usually given a whole /64 and could otherwise rotate through it freely.
// An unparseable value is used as is.
func clientAddressKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	prefix, err := addr.WithZone("").Prefix(64)
	if err != nil {
		return ip
	}
	return prefix.String()
}
