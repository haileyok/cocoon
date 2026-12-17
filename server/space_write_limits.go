package server

import (
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/labstack/echo/v4"
)

// spaceWriteLimits are the points each account may spend on space writes, as
// the reference's space-write-hour and space-write-day: 3 to create a record or
// 2 to put one, 1 to delete one, 2 to put a member, and 1 for anything else.
// Public repo writes are not counted in them.
var spaceWriteLimits = [...]rateLimit{
	{time.Hour, 5000},
	{24 * time.Hour, 35000},
}

// spaceWriteLimiter counts the points local accounts have spent. The reference
// limits nothing unless its operator asks for it, and neither does Cocoon: the
// limiter counts only if it is enabled.
type spaceWriteLimiter struct {
	enabled bool
	mu      sync.Mutex
	spent   map[string]*[len(spaceWriteLimits)]spentPoints // by the writer's DID
}

type spentPoints struct {
	start  time.Time
	points int
}

// limitStatus is where an account stands in one window.
type limitStatus struct {
	limit     rateLimit
	remaining int
	resetAt   time.Time
}

// spend counts points for did in every window, whether or not there is room,
// and returns the tightest window and whether all of them had room.
func (l *spaceWriteLimiter) spend(did string, points int, now time.Time) (limitStatus, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	account := l.spent[did]
	if account == nil {
		if l.spent == nil {
			l.spent = map[string]*[len(spaceWriteLimits)]spentPoints{}
		}
		account = &[len(spaceWriteLimits)]spentPoints{}
		l.spent[did] = account
	}
	var tightest limitStatus
	ok := true
	for i, limit := range spaceWriteLimits {
		w := &account[i]
		if now.Sub(w.start) >= limit.window {
			*w = spentPoints{start: now}
		}
		w.points += points
		status := limitStatus{limit, max(0, limit.limit-w.points), w.start.Add(limit.window)}
		over := w.points > limit.limit
		if i == 0 || ok && (over || status.remaining < tightest.remaining) {
			tightest = status
		}
		ok = ok && !over
	}
	return tightest, ok
}

// spendSpaceWritePoints counts a write by did, and refuses it if the account
// has spent its points. The response's headers say what is left.
func (s *Server) spendSpaceWritePoints(e echo.Context, did string, points int) error {
	if !s.spaceWriteLimiter.enabled || points < 1 {
		return nil
	}
	now := s.limitNow()
	status, ok := s.spaceWriteLimiter.spend(did, points, now)
	h := e.Response().Header()
	h.Set("RateLimit-Limit", strconv.Itoa(status.limit.limit))
	h.Set("RateLimit-Reset", strconv.FormatInt(status.resetAt.Unix(), 10))
	h.Set("RateLimit-Remaining", strconv.Itoa(status.remaining))
	h.Set("RateLimit-Policy", fmt.Sprintf("%d;w=%d", status.limit.limit, int(status.limit.window.Seconds())))
	h.Add("Access-Control-Expose-Headers", "RateLimit-Limit, RateLimit-Reset, RateLimit-Remaining, RateLimit-Policy")
	if ok {
		return nil
	}
	wait := status.resetAt.Sub(now)
	h.Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
	h.Add("Access-Control-Expose-Headers", "Retry-After")
	return errRateLimited()
}
