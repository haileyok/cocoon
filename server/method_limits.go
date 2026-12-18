package server

import (
	"fmt"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

// The reference PDS's limits for the methods whose handlers apply none
// themselves. handleMethod applies them, after auth.
var (
	// per account
	accountMethodLimits = map[string][]rateLimit{
		"com.atproto.identity.updateHandle":           {{5 * time.Minute, 10}, {24 * time.Hour, 50}},
		"com.atproto.server.requestEmailConfirmation": {{time.Hour, 5}, {24 * time.Hour, 15}},
		"com.atproto.server.requestEmailUpdate":       {{time.Hour, 5}, {24 * time.Hour, 15}},
		"com.atproto.server.requestAccountDelete":     {{time.Hour, 5}, {24 * time.Hour, 15}},
	}
	// per client address (see limitPool.allowClient)
	clientMethodLimits = map[string][]rateLimit{
		"com.atproto.server.createAccount": {{5 * time.Minute, 100}},
	}
)

// limitMethod applies the limits of the method nsid, if it has any here.
func (s *Server) limitMethod(nsid string, next echo.HandlerFunc) echo.HandlerFunc {
	byAccount, byClient := accountMethodLimits[nsid], clientMethodLimits[nsid]
	if byAccount == nil && byClient == nil {
		return next
	}
	pool := new(limitPool)
	return func(e echo.Context) error {
		now := s.limitNow()
		var status limitStatus
		if byClient != nil {
			status = pool.countClient(limitRule{limits: byClient}, "", e.RealIP(), now)
		} else {
			status = pool.count(limitRule{limits: byAccount}, e.Get("repo").(*models.RepoActor).Repo.Did, now)
		}
		if !withinLimit(e, status, now) {
			return rateLimitExceeded(e)
		}
		return next(e)
	}
}

// withinLimit tells the client how it stands with the limit that its request was
// counted against, in the reference's headers (xrpc-server's
// rate-limiter-http.ts), and reports whether the request may go on.
func withinLimit(e echo.Context, st limitStatus, now time.Time) bool {
	st.setHeaders(e.Response().Header(), now)
	return st.ok
}

func (st limitStatus) setHeaders(h http.Header, now time.Time) {
	if h.Get("RateLimit-Limit") == "" { // deleteAccount is counted twice
		h.Add("Access-Control-Expose-Headers", "RateLimit-Limit, RateLimit-Reset, RateLimit-Remaining, RateLimit-Policy")
	}
	h.Set("RateLimit-Limit", strconv.Itoa(st.limit.limit))
	h.Set("RateLimit-Reset", strconv.FormatInt(st.resets.Unix(), 10))
	h.Set("RateLimit-Remaining", strconv.Itoa(st.remaining))
	h.Set("RateLimit-Policy", fmt.Sprintf("%d;w=%d", st.limit.limit, int(st.limit.window.Seconds())))
	if !st.ok {
		h.Set("Retry-After", strconv.Itoa(int(math.Ceil(st.resets.Sub(now).Seconds()))))
		h.Add("Access-Control-Expose-Headers", "Retry-After")
	}
}
