package server

import (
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

// spend counts points for did in every window, whether or not there is room,
// and returns where that leaves the tightest one.
func (l *spaceWriteLimiter) spend(did string, points int, now time.Time) limitStatus {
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
	for i, limit := range spaceWriteLimits {
		w := &account[i]
		if now.Sub(w.start) >= limit.window {
			*w = spentPoints{start: now}
		}
		w.points += points
		status := limitStatus{
			ok: w.points <= limit.limit, limit: limit,
			remaining: max(0, limit.limit-w.points), resets: w.start.Add(limit.window),
		}
		if i == 0 {
			tightest = status
		} else {
			tightest = tightest.tighter(status)
		}
	}
	return tightest
}

// spendSpaceWritePoints counts a write by did, and refuses it if the account
// has spent its points. The response's headers say what is left.
func (s *Server) spendSpaceWritePoints(e echo.Context, did string, points int) error {
	if !s.spaceWriteLimiter.enabled || points < 1 {
		return nil
	}
	now := s.limitNow()
	if !withinLimit(e, s.spaceWriteLimiter.spend(did, points, now), now) {
		return errRateLimited()
	}
	return nil
}
