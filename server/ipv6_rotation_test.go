package server

import (
	"fmt"
	"net"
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
// window. Between the rounds, as many IPv4 clients push every first-round
// /64 out of the host tier, so the second round meets the host tier's
// eviction. No /64 may get its second request, and the two /48s together get
// exactly their /48 budget, however many /64s they use.

func rotationIP(i int) string { return fmt.Sprintf("2001:db8:%x:%x::1", 0x10+i%2, i/2) }

// rotateIPv6 calls allow from n /64s spread over two /48s, twice each, all
// within one window, with n IPv4 clients in between. tracked reports whether
// the host tier holds a /64.
func rotateIPv6(t *testing.T, n int, allow func(ip string) bool, tracked func(ip string) bool) {
	t.Helper()
	allowed := make([]uint8, n)
	total := 0
	round := func() {
		for i := range n {
			if allow(rotationIP(i)) {
				allowed[i]++
				total++
			}
		}
	}
	round()
	for i := range n {
		if ip := fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255); !allow(ip) {
			t.Fatalf("IPv4 client %s refused", ip)
		}
	}
	for i, c := range allowed {
		if c > 0 && tracked(rotationIP(i)) {
			t.Fatalf("%s is still in the host tier after %d other clients: the second round would not meet eviction", rotationIP(i), n)
		}
	}
	round()
	twice := 0
	for _, c := range allowed {
		if c > 1 {
			twice++
		}
	}
	if twice > 0 {
		t.Errorf("%d of %d /64s were allowed a second request within one window, over their limit of 1: the limiter forgot them", twice, n)
	}
	if want := 2 * siteLimitFactor; total != want {
		t.Errorf("two /48s got %d requests within one window from %d /64s, want exactly %d (each /48's budget)", total, n, want)
	}
}

// The OAuth endpoints' limiters, rotated through more /64s than they track.
func TestOauthRateLimitResistsIPv6Rotation(t *testing.T) {
	setLimit(t, &parAddressLimit, 1)
	setLimit(t, &clientFetchLimit, 1)
	setLimit(t, &parRenewalLimit, 1)
	now := time.Now()
	for _, tt := range []struct {
		name    string
		allow   func(l *oauthLimiter, ip string) bool
		tracked func(l *oauthLimiter, key string) bool
	}{
		{"requests", func(l *oauthLimiter, ip string) bool { return l.allowPar(ip, now) },
			func(l *oauthLimiter, key string) bool { _, ok := l.parAddresses.keys.entries["par-"+key]; return ok }},
		{"renewals", func(l *oauthLimiter, ip string) bool { return l.allowRenewal(ip, now) },
			func(l *oauthLimiter, key string) bool {
				_, ok := l.parAddresses.keys.entries["renewal-"+key]
				return ok
			}},
		{"fetches", func(l *oauthLimiter, ip string) bool { return l.allow(clientFetchLimit, "fetch", ip, now) },
			func(l *oauthLimiter, key string) bool { _, ok := l.minute.keys.entries["fetch-"+key]; return ok }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var l oauthLimiter
			rotateIPv6(t, oauthLimiterMaxKeys+64, func(ip string) bool { return tt.allow(&l, ip) },
				func(ip string) bool { return tt.tracked(&l, clientAddressKey(ip)) })
		})
	}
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
		r.RemoteAddr = net.JoinHostPort(ip, "1234")
		return s.allowKeyReservation(e.NewContext(r, httptest.NewRecorder()), "signing")
	}, func(ip string) bool {
		_, ok := s.unauthLimits.reserveSigning.keys.entries[clientAddressKey(ip)]
		return ok
	})
}
