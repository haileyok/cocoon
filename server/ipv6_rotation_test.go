package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
)

// An attacker with two IPv6 /48s (Hurricane Electric's tunnel broker hands
// them out free) holds about 131k /64s. Cycling through more /64s than a
// limiter tracks used to evict every key before its next use, so each request
// started a fresh count and the per-/64 limit limited nothing. These tests
// lower the per-host limit to 1 and send from every /64 twice within one
// window: no /64 may get its second request, and the two /48s together may
// get only a small, fixed number, however many /64s they use.

// rotationSiteBound is the most requests the rotation tests accept from one
// /48 in a window when the per-host limit is 1. The site tier allows
// siteLimitFactor (8) times that; this leaves room without letting a /48 that
// is limited per /64 only (tens of thousands of requests here) pass.
const rotationSiteBound = 64

// rotateIPv6 calls allow from n /64s spread over two /48s, twice each, all
// within one window.
func rotateIPv6(t *testing.T, n int, allow func(ip string) bool) {
	t.Helper()
	allowed := make([]uint8, n)
	total := 0
	for range 2 {
		for i := range n {
			if allow(fmt.Sprintf("2001:db8:%x:%x::1", 0x10+i%2, i/2)) {
				allowed[i]++
				total++
			}
		}
	}
	twice := 0
	for _, c := range allowed {
		if c > 1 {
			twice++
		}
	}
	if twice > 0 {
		t.Errorf("%d of %d /64s were allowed a second request within one window, over their limit of 1: the limiter forgot them", twice, n)
	}
	if total > 2*rotationSiteBound {
		t.Errorf("two /48s got %d requests within one window from %d /64s, want at most %d", total, n, 2*rotationSiteBound)
	}
}

// The OAuth endpoints' limiter, rotated through more /64s than it tracks.
func TestOauthRateLimitResistsIPv6Rotation(t *testing.T) {
	saved := oauthEndpointLimits["revoke"]
	oauthEndpointLimits["revoke"] = 1
	t.Cleanup(func() { oauthEndpointLimits["revoke"] = saved })
	s := &Server{}
	now := time.Now()
	s.limitClock = func() time.Time { return now }
	h := s.oauthRateLimit("revoke")(func(e echo.Context) error { return e.NoContent(http.StatusOK) })
	e := echo.New()
	r := httptest.NewRequest(http.MethodPost, "/oauth/revoke", nil)
	rotateIPv6(t, oauthLimiterMaxKeys+64, func(ip string) bool {
		r.RemoteAddr = "[" + ip + "]:1234"
		w := httptest.NewRecorder()
		if err := h(e.NewContext(r, w)); err != nil {
			t.Fatal(err)
		}
		return w.Code == http.StatusOK
	})
}

// The unauthenticated limiters (here signing-key reservations, whose pool an
// attacker would most like to fill), rotated through more /64s than a pool
// tracks.
func TestKeyReservationLimitResistsIPv6Rotation(t *testing.T) {
	saved := keyReservationLimits
	keyReservationLimits = []rateLimit{{saved[0].window, 1}, {saved[1].window, 1}}
	t.Cleanup(func() { keyReservationLimits = saved })
	s := &Server{}
	now := time.Now()
	s.limitClock = func() time.Time { return now }
	e := echo.New()
	r := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.server.reserveSigningKey", nil)
	rotateIPv6(t, defaultPoolKeys+64, func(ip string) bool {
		r.RemoteAddr = "[" + ip + "]:1234"
		return s.allowKeyReservation(e.NewContext(r, nil), "signing")
	})
}
