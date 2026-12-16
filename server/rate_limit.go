package server

import (
	"net/http"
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
	windows   map[string]*limitWindow
	lastSweep time.Time
}

type limitWindow struct {
	start time.Time
	n     int
}

// take records one event for key unless the key has reached limit in its
// current window, in which case it reports false.
func (l *windowLimiter) take(key string, window time.Duration, limit int, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.windows == nil {
		l.windows = map[string]*limitWindow{}
	}
	// Drop finished windows now and then so the map tracks only recent keys.
	if now.Sub(l.lastSweep) >= window {
		for k, w := range l.windows {
			if now.Sub(w.start) >= window {
				delete(l.windows, k)
			}
		}
		l.lastSweep = now
	}
	w := l.windows[key]
	if w == nil || now.Sub(w.start) >= window {
		w = &limitWindow{start: now}
		l.windows[key] = w
	}
	if w.n >= limit {
		return false
	}
	w.n++
	return true
}

// loginLimiter applies loginLimits, one windowLimiter per window.
type loginLimiter struct {
	windows [2]windowLimiter
}

// allow records one password attempt for identifier from the request's
// client IP, and reports whether it is within the limits.
func (l *loginLimiter) allow(e echo.Context, identifier string) bool {
	key := strings.ToLower(strings.TrimSpace(identifier)) + "-" + e.RealIP()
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
