package server

import (
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestMethodLimits checks the reference PDS's limits, and that each answer says
// in its headers where the client stands with them.
func TestMethodLimits(t *testing.T) {
	s := newRoutedTestServer(t)
	now := time.Unix(1_800_000_000, 0)
	s.limitClock = func() time.Time { return now }
	signIn := func(handle string) string {
		account := s.createTestAccount(t, handle)
		repo, err := s.getRepoActorByDid(t.Context(), account.Did)
		if err != nil {
			t.Fatal(err)
		}
		session, err := s.createSession(t.Context(), &repo.Repo)
		if err != nil {
			t.Fatal(err)
		}
		return "Bearer " + session.AccessToken
	}
	alice, bob := signIn("alice.test"), signIn("bob.test")
	const nsid = "/xrpc/com.atproto."
	call := func(method, auth, ip string) *httptest.ResponseRecorder {
		// No method here gets further than its input with this body.
		r := httptest.NewRequest("POST", nsid+method, strings.NewReader(`{"handle":7,"identifier":"alice.test","password":"wrong","did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa","token":"x","email":7}`))
		r.Header.Set("Content-Type", "application/json")
		if strings.Contains(method, "request") && auth != "" {
			r = httptest.NewRequest("POST", nsid+method, nil)
		}
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		r.RemoteAddr = ip + ":1"
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		return w
	}
	for _, tc := range []struct {
		method, auth, other string
		limits              []rateLimit // the shortest window first
		countsRefused       bool
	}{
		{"identity.updateHandle", alice, bob, []rateLimit{{5 * time.Minute, 10}, {24 * time.Hour, 50}}, false},
		{"server.requestEmailConfirmation", alice, bob, []rateLimit{{time.Hour, 5}, {24 * time.Hour, 15}}, false},
		{"server.requestEmailUpdate", alice, bob, []rateLimit{{time.Hour, 5}, {24 * time.Hour, 15}}, false},
		{"server.requestAccountDelete", alice, bob, []rateLimit{{time.Hour, 5}, {24 * time.Hour, 15}}, false},
		{"server.createAccount", "", "", []rateLimit{{5 * time.Minute, 100}}, false},
		{"server.resetPassword", "", "", []rateLimit{{5 * time.Minute, 50}}, false},
		// An attempt that one window refuses still counts in the other.
		{"server.createSession", "", "", []rateLimit{{5 * time.Minute, 30}, {24 * time.Hour, 300}}, true},
	} {
		t.Run(tc.method, func(t *testing.T) {
			type window struct {
				start time.Time
				count int
			}
			windows := make([]window, len(tc.limits))
			seen := map[string]int{}
			random := rand.New(rand.NewPCG(1, 2))
			for i := range 2000 {
				// Most come close together, some after a window has ended.
				now = now.Add(time.Duration(random.Int64N(int64(tc.limits[0].window) / int64(tc.limits[0].limit))))
				if random.IntN(200) == 0 {
					now = now.Add(tc.limits[random.IntN(len(tc.limits))].window)
				}

				refusing := -1
				for j, limit := range tc.limits {
					w := &windows[j]
					if now.Sub(w.start) >= limit.window {
						*w = window{start: now}
					}
					if w.count == limit.limit && (refusing < 0 || w.start.Add(limit.window).After(windows[refusing].start.Add(tc.limits[refusing].window))) {
						refusing = j
					}
				}
				nearest := 0
				for j, limit := range tc.limits {
					if w := &windows[j]; w.count < limit.limit && (refusing < 0 || tc.countsRefused) {
						w.count++
					}
					if limit.limit-windows[j].count < tc.limits[nearest].limit-windows[nearest].count {
						nearest = j
					}
				}
				status := "allowed"
				if refusing >= 0 {
					nearest, status = refusing, "refused"
				}
				limit, resets := tc.limits[nearest], windows[nearest].start.Add(tc.limits[nearest].window)
				want := fmt.Sprintf("%s %d %d %d %d;w=%d", status, limit.limit, limit.limit-windows[nearest].count, resets.Unix(), limit.limit, int(limit.window.Seconds()))
				wantRetry, wantExposed := "", "RateLimit-Limit, RateLimit-Reset, RateLimit-Remaining, RateLimit-Policy"
				if refusing >= 0 {
					want = fmt.Sprintf("%s %d 0 %d %d;w=%d", status, limit.limit, resets.Unix(), limit.limit, int(limit.window.Seconds()))
					wantRetry, wantExposed = fmt.Sprint(int(math.Ceil(resets.Sub(now).Seconds()))), wantExposed+", Retry-After"
				}

				w := call(tc.method, tc.auth, "192.0.2.1")
				h := w.Header()
				status = "allowed"
				if w.Code == http.StatusTooManyRequests {
					status = "refused"
					if want := `{"error":"RateLimitExceeded","message":"Rate Limit Exceeded"}`; w.Body.String() != want {
						t.Fatalf("refused with %s", w.Body)
					}
				}
				got := strings.Join([]string{status, h.Get("RateLimit-Limit"), h.Get("RateLimit-Remaining"), h.Get("RateLimit-Reset"), h.Get("RateLimit-Policy")}, " ")
				if exposed := strings.Join(h.Values("Access-Control-Expose-Headers"), ", "); got != want || h.Get("Retry-After") != wantRetry || exposed != wantExposed {
					t.Fatalf("request %d at %v: %s, Retry-After %q, exposed %q\nwant %s, Retry-After %q, exposed %q", i+1, now, got, h.Get("Retry-After"), exposed, want, wantRetry, wantExposed)
				}
				seen[fmt.Sprint(status, " by window ", nearest)]++
				if status == "refused" {
					if w := call(tc.method, tc.other, fmt.Sprintf("198.51.%d.%d", i/250, i%250)); w.Code == http.StatusTooManyRequests {
						t.Fatalf("another account at another address is refused too: %v", w.Header())
					}
					now = now.Add(limit.window / 7)
				}
			}
			for j := range tc.limits {
				for _, status := range []string{"allowed", "refused"} {
					if seen[fmt.Sprint(status, " by window ", j)] == 0 {
						t.Errorf("never %s by window %d: %v", status, j, seen)
					}
				}
			}
		})
	}
}
