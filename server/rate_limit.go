package server

import (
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

func rateLimitExceeded(e echo.Context) error {
	return e.JSON(429, map[string]string{"error": "RateLimitExceeded", "message": "Rate Limit Exceeded"})
}

// rateLimit is a number of events allowed per window.
type rateLimit struct {
	window time.Duration
	limit  int
}

// maxLimiterKeys bounds each window of a keyedLimiter. When a window is full
// of live keys, a new key is refused rather than tracked.
const maxLimiterKeys = 100_000

// keyedLimiter applies up to two rateLimits to arbitrary keys. An event is
// counted only if every limit allows it, so refused requests cost the key
// nothing and add no map entries.
type keyedLimiter struct {
	mu      sync.Mutex
	windows [2]windowLimiter
}

func (l *keyedLimiter) allow(limits []rateLimit, key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, lim := range limits {
		if !l.windows[i].allows(key, lim.window, lim.limit, now) {
			return false
		}
	}
	for i, lim := range limits {
		if !l.windows[i].takeCapped(key, lim.window, lim.limit, maxLimiterKeys, now) {
			return false
		}
	}
	return true
}

// allows reports whether take would record an event for key, without
// recording one or adding key to the map.
func (l *windowLimiter) allows(key string, window time.Duration, limit int, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.windows[key]
	return w == nil || now.Sub(w.start) >= window || w.n < limit
}

// takeCapped is take, but refuses a key it doesn't already track once
// maxKeys live keys are tracked.
func (l *windowLimiter) takeCapped(key string, window time.Duration, limit, maxKeys int, now time.Time) bool {
	l.mu.Lock()
	if _, tracked := l.windows[key]; !tracked && len(l.windows) >= maxKeys {
		for k, w := range l.windows {
			if now.Sub(w.start) >= window {
				delete(l.windows, k)
			}
		}
		l.lastSweep = now
		if len(l.windows) >= maxKeys {
			l.mu.Unlock()
			return false
		}
	}
	l.mu.Unlock()
	return l.take(key, window, limit, now)
}

// keys reports how many keys the limiter tracks.
func (l *windowLimiter) keys() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.windows)
}
