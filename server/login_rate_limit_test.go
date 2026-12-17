package server

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/labstack/echo/v4"
)

func createSessionFrom(s *Server, remoteAddr, xff, identifier, password string) int {
	body, _ := json.Marshal(map[string]string{"identifier": identifier, "password": password})
	r := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.server.createSession", strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = remoteAddr
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	return w.Code
}

// Password guessing against one account from one client stops after 30
// attempts in five minutes, as in the reference PDS, and a client can't
// reset its count by sending a made-up X-Forwarded-For.
func TestCreateSessionRateLimit(t *testing.T) {
	s := newServerFromArgs(t, "dev")
	acct := s.createTestAccount(t, "ratelimit.pds.test")
	const attacker = "203.0.113.7:4000"

	for i := range loginLimits[0].limit {
		// A forged header from a public peer must not change the key.
		xff := ""
		if i%2 == 1 {
			xff = fmt.Sprintf("198.51.100.%d", i)
		}
		if code := createSessionFrom(s, attacker, xff, acct.Handle, "wrong-password"); code == http.StatusTooManyRequests {
			t.Fatalf("attempt %d limited early", i+1)
		}
	}
	if code := createSessionFrom(s, attacker, "198.51.100.200", acct.Handle, "wrong-password"); code != http.StatusTooManyRequests {
		t.Fatalf("attempt over the limit: %d, want 429", code)
	}
	// Even the right password is refused until the window ends.
	if code := createSessionFrom(s, attacker, "", acct.Handle, acct.Password); code != http.StatusTooManyRequests {
		t.Fatalf("correct password over the limit: %d, want 429", code)
	}
	// The identifier is matched however it is cased.
	if code := createSessionFrom(s, attacker, "", strings.ToUpper(acct.Handle), acct.Password); code != http.StatusTooManyRequests {
		t.Fatalf("re-cased identifier over the limit: %d, want 429", code)
	}

	// The account's owner, elsewhere, still signs in.
	if code := createSessionFrom(s, "203.0.113.8:4000", "", acct.Handle, acct.Password); code != http.StatusOK {
		t.Fatalf("other client: %d, want 200", code)
	}
	// Behind a reverse proxy on a private address, clients are told apart
	// by the address the proxy reports.
	if code := createSessionFrom(s, "10.0.0.2:4000", "203.0.113.7", acct.Handle, acct.Password); code != http.StatusTooManyRequests {
		t.Fatalf("limited client via proxy: %d, want 429", code)
	}
	if code := createSessionFrom(s, "10.0.0.2:4000", "203.0.113.9", acct.Handle, acct.Password); code != http.StatusOK {
		t.Fatalf("other client via proxy: %d, want 200", code)
	}
}

// The browser sign-in form is limited the same way.
func TestAccountSigninRateLimit(t *testing.T) {
	s := newServerFromArgs(t, "dev")
	acct := s.createTestAccount(t, "ratelimit-web.pds.test")
	post := func(password string) *httptest.ResponseRecorder {
		form := url.Values{"username": {acct.Handle}, "password": {password}}
		r := httptest.NewRequest(http.MethodPost, "https://"+testHostname+"/account/signin", strings.NewReader(form.Encode()))
		r.Header.Set("Origin", "https://"+testHostname)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = "203.0.113.7:4000"
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		return w
	}
	for range loginLimits[0].limit {
		if w := post("wrong-password"); w.Code != http.StatusSeeOther {
			t.Fatalf("wrong password: %d", w.Code)
		}
	}
	w := post(acct.Password)
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/account/signin") {
		t.Fatalf("over the limit: %d %q, want a redirect back to sign-in", w.Code, w.Header().Get("Location"))
	}
	r := httptest.NewRequest(http.MethodGet, "https://"+testHostname+"/account/signin", nil)
	for _, c := range w.Result().Cookies() {
		r.AddCookie(c)
	}
	page := httptest.NewRecorder()
	s.echo.ServeHTTP(page, r)
	if !strings.Contains(page.Body.String(), "Too many sign-in attempts") {
		t.Fatal("over the limit, the sign-in page doesn't say so")
	}
}

func TestWindowLimiter(t *testing.T) {
	var l limitPool
	rule := limitRule{limits: []rateLimit{{time.Minute, 3}}, maxKeys: noKeyCap}
	now := time.Unix(1_000_000, 0)
	for i := range 3 {
		if !l.allow(rule, "k", now.Add(time.Duration(i)*time.Second)) {
			t.Fatalf("take %d refused", i+1)
		}
	}
	if l.allow(rule, "k", now.Add(10*time.Second)) {
		t.Fatal("fourth take in the window allowed")
	}
	if !l.allow(rule, "other", now.Add(10*time.Second)) {
		t.Fatal("another key was limited")
	}
	if !l.allow(rule, "k", now.Add(time.Minute)) {
		t.Fatal("take in the next window refused")
	}
	// Finished windows are swept.
	l.allow(rule, "k", now.Add(10*time.Minute))
	if l.len() != 1 {
		t.Fatalf("%d windows tracked after a sweep, want 1", l.len())
	}
}

// deleteAccount is limited per /64, and per /48 at siteLimitFactor /64s'
// worth, not per address: rotating through a /64 neither gets around the
// limit nor adds keys.
func TestDeleteAccountLimitGroupsIPv6(t *testing.T) {
	s := &Server{}
	now := time.Now()
	s.limitClock = func() time.Time { return now }
	e := echo.New()
	r := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.server.deleteAccount", nil)
	call := func(ip string) bool {
		r.RemoteAddr = net.JoinHostPort(ip, "1234")
		return s.allowDeleteAccount(e.NewContext(r, httptest.NewRecorder()))
	}
	for i := range deleteAccountLimit {
		if !call(fmt.Sprintf("2001:db8:1:0::%x", i+1)) {
			t.Fatalf("call %d refused early", i+1)
		}
	}
	if call("2001:db8:1:0:ffff::1") {
		t.Fatal("another address in the same /64 was not limited")
	}
	if n := s.deleteAccountLimits.len(); n != 2 {
		t.Fatalf("%d keys for one /64, want 2 (its /64 and /48)", n)
	}
	for i := 1; i < siteLimitFactor; i++ {
		for j := range deleteAccountLimit {
			if !call(fmt.Sprintf("2001:db8:1:%x::%x", i, j+1)) {
				t.Fatalf("/64 %d call %d refused before the /48 was full", i, j+1)
			}
		}
	}
	if call("2001:db8:1:ff::1") {
		t.Fatal("the /48 got more than siteLimitFactor /64s' worth")
	}
	if !call("2001:db8:2::1") {
		t.Fatal("another /48 was limited")
	}
	if !call("192.0.2.1") {
		t.Fatal("an IPv4 client was limited")
	}
}

// loginFrom sends l attempts from a client address.
func loginFrom(l *loginLimiter) func(ip, identifier string, now time.Time) bool {
	r := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.server.createSession", nil)
	c := echo.New().NewContext(r, httptest.NewRecorder())
	return func(ip, identifier string, now time.Time) bool {
		r.RemoteAddr = net.JoinHostPort(ip, "1234")
		return l.allow(c, identifier, now)
	}
}

// A per-identifier key is the same size however long the identifier, so long
// identifiers can't make the pools grow faster. Keys still tell identifiers
// and clients apart, ignoring case, surrounding space and the rest of a /64.
func TestLoginKeysAreFixedSize(t *testing.T) {
	var l loginLimiter
	attempt := loginFrom(&l)
	now := time.Unix(1_000_000, 0)
	for _, n := range []int{1, 253, maxLoginIdentifierBytes} {
		if !attempt("192.0.2.1", strings.Repeat("a", n), now) {
			t.Fatalf("%d-byte identifier refused", n)
		}
	}
	for i := range l.windows {
		if n := l.windows[i].len(); n != 3 {
			t.Fatalf("window %d tracks %d keys, want 3", i, n)
		}
		for k := range l.windows[i].keys.entries {
			if len(k) != loginKeyBytes {
				t.Errorf("window %d has a %d-byte key, want %d", i, len(k), loginKeyBytes)
			}
		}
	}
	same := [][2][2]string{
		{{"alice.test", "192.0.2.1"}, {" Alice.TEST\t", "192.0.2.1"}},
		{{"alice.test", "2001:db8:1:2::1"}, {"alice.test", "2001:db8:1:2:ffff::9"}},
	}
	for _, c := range same {
		if loginKey(c[0][0], c[0][1]) != loginKey(c[1][0], c[1][1]) {
			t.Errorf("%q from %s and %q from %s have different keys", c[0][0], c[0][1], c[1][0], c[1][1])
		}
	}
	differ := [][2][2]string{
		{{"alice.test", "192.0.2.1"}, {"bob.test", "192.0.2.1"}},
		// Without a separator these would hash the same bytes.
		{{"alice.test1", "92.0.2.1"}, {"alice.test", "192.0.2.1"}},
		{{"alice.test", "192.0.2.1"}, {"alice.test", "192.0.2.2"}},
		{{"alice.test", "2001:db8:1:2::1"}, {"alice.test", "2001:db8:1:3::1"}},
	}
	for _, c := range differ {
		if loginKey(c[0][0], c[0][1]) == loginKey(c[1][0], c[1][1]) {
			t.Errorf("%q from %s and %q from %s share a key", c[0][0], c[0][1], c[1][0], c[1][1])
		}
	}
}

// An identifier longer than any account's is refused before the limiter, at
// each endpoint that checks a password: it adds no keys and doesn't count
// against the client. One at the bound is counted as usual.
func TestOverlongLoginIdentifierSkipsLimiter(t *testing.T) {
	s := newServerFromArgs(t, "dev")
	send := func(ip, path, contentType, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "https://"+testHostname+path, strings.NewReader(body))
		r.Header.Set("Origin", "https://"+testHostname)
		r.Header.Set("Content-Type", contentType)
		r.RemoteAddr = net.JoinHostPort(ip, "4000")
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		return w
	}
	jsonBody := func(v map[string]string) string {
		b, _ := json.Marshal(v)
		return string(b)
	}
	body := func(w *httptest.ResponseRecorder) string { return w.Body.String() }
	// The sign-in form answers with a redirect; its message is on the page
	// the redirect leads to.
	flash := func(w *httptest.ResponseRecorder) string {
		r := httptest.NewRequest(http.MethodGet, "https://"+testHostname+"/account/signin", nil)
		for _, c := range w.Result().Cookies() {
			r.AddCookie(c)
		}
		page := httptest.NewRecorder()
		s.echo.ServeHTTP(page, r)
		return page.Body.String()
	}
	for _, tc := range []struct {
		name string
		ip   string
		send func(ip, identifier string) *httptest.ResponseRecorder
		code int
		says func(*httptest.ResponseRecorder) string
		want string // what an unknown account gets
	}{
		{"createSession", "203.0.113.1", func(ip, id string) *httptest.ResponseRecorder {
			return send(ip, "/xrpc/com.atproto.server.createSession", echo.MIMEApplicationJSON,
				jsonBody(map[string]string{"identifier": id, "password": "wrong-password"}))
		}, http.StatusUnauthorized, body, `"error":"AuthenticationRequired"`},
		{"account sign-in", "203.0.113.2", func(ip, id string) *httptest.ResponseRecorder {
			return send(ip, "/account/signin", echo.MIMEApplicationForm,
				url.Values{"username": {id}, "password": {"wrong-password"}}.Encode())
		}, http.StatusSeeOther, flash, "Handle or password is incorrect."},
		{"deleteAccount", "203.0.113.3", func(ip, id string) *httptest.ResponseRecorder {
			return send(ip, "/xrpc/com.atproto.server.deleteAccount", echo.MIMEApplicationJSON,
				jsonBody(map[string]string{"did": "did:web:" + id[len("did:web:"):], "password": "wrong-password", "token": "wrong-token"}))
		}, http.StatusBadRequest, body, `"error":"InvalidRequest"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := s.loginLimits.len()
			w := tc.send(tc.ip, strings.Repeat("a", maxLoginIdentifierBytes+1))
			if w.Code != tc.code {
				t.Fatalf("over-long identifier: %d %s, want %d", w.Code, w.Body.String(), tc.code)
			}
			if got := tc.says(w); !strings.Contains(got, tc.want) {
				t.Fatalf("over-long identifier: the response doesn't say %q, as for an unknown account: %.300s", tc.want, got)
			}
			if n := s.loginLimits.len() - before; n != 0 {
				t.Fatalf("an over-long identifier added %d limiter keys, want none", n)
			}
			if w := tc.send(tc.ip, strings.Repeat("a", maxLoginIdentifierBytes)); w.Code != tc.code {
				t.Fatalf("identifier at the bound: %d %s, want %d", w.Code, w.Body.String(), tc.code)
			}
			if s.loginLimits.len() == before {
				t.Fatal("an identifier at the bound was not counted")
			}
		})
	}
}

// One client gets loginClientLimits' attempts an hour across all
// identifiers, however fast it sends them; an attempt over them isn't counted
// per identifier, and other clients are unaffected. A /48 gets
// siteLimitFactor times that, also for the hour.
func TestLoginLimiterClientCeiling(t *testing.T) {
	if len(loginClientLimits.limits) != 1 || loginClientLimits.limits[0].window != time.Hour {
		t.Fatalf("loginClientLimits is %v, want one hourly limit", loginClientLimits.limits)
	}
	lim := loginClientLimits.limits[0]
	now := time.Unix(1_000_000, 0)
	late := now.Add(lim.window - time.Second)

	t.Run("host", func(t *testing.T) {
		var l loginLimiter
		attempt := loginFrom(&l)
		for n := range lim.limit {
			if !attempt("192.0.2.1", fmt.Sprintf("user%d.test", n), now) {
				t.Fatalf("attempt %d refused before the client's %d", n+1, lim.limit)
			}
		}
		keys := [2]int{l.windows[0].len(), l.windows[1].len()}
		if attempt("192.0.2.1", "another.test", late) {
			t.Fatalf("an attempt over the client's %d an hour was allowed", lim.limit)
		}
		if got := [2]int{l.windows[0].len(), l.windows[1].len()}; got != keys {
			t.Fatalf("a refused attempt was counted per identifier: %v keys, want %v", got, keys)
		}
		if !attempt("192.0.2.2", "another.test", late) {
			t.Fatal("another client was limited")
		}
		if !attempt("192.0.2.1", "another.test", now.Add(lim.window)) {
			t.Fatal("an attempt in the next hour was refused")
		}
	})

	t.Run("/48", func(t *testing.T) {
		var l loginLimiter
		attempt := loginFrom(&l)
		// Fill the /48's budget from siteLimitFactor /64s, one every few
		// minutes across the hour.
		sent := 0
		for h := range siteLimitFactor {
			at := now.Add(time.Duration(h) * lim.window / siteLimitFactor)
			for i := range lim.limit {
				if !attempt(fmt.Sprintf("2001:db8:1:%x::1", h), fmt.Sprintf("user%d.test", sent), at) {
					t.Fatalf("/64 %d, attempt %d refused before the /48's %d", h, i+1, siteLimitFactor*lim.limit)
				}
				sent++
			}
		}
		if attempt("2001:db8:1:ffff::1", "another.test", late) {
			t.Fatalf("a /48 got more than siteLimitFactor × %d attempts in an hour", lim.limit)
		}
		if !attempt("2001:db8:2::1", "another.test", late) {
			t.Fatal("another /48 was limited")
		}
		if !attempt("2001:db8:1:ffff::1", "another.test", now.Add(lim.window)) {
			t.Fatal("an attempt from the /48 in the next hour was refused")
		}
	})
}

// Every pool has a key cap, so no stream of attempts grows the limiter past
// defaultPoolKeys keys a pool.
func TestLoginLimiterKeyCap(t *testing.T) {
	var l loginLimiter
	attempt := loginFrom(&l)
	now := time.Unix(1_000_000, 0)
	for i := range defaultPoolKeys + 10_000 {
		ip := fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255)
		if !attempt(ip, fmt.Sprintf("user%d.test", i), now) {
			t.Fatalf("attempt %d refused", i+1)
		}
	}
	for name, n := range map[string]int{
		"client":      l.clients.len(),
		"five-minute": l.windows[0].len(),
		"day":         l.windows[1].len(),
	} {
		if n != defaultPoolKeys {
			t.Errorf("%s pool tracks %d keys, want its cap of %d", name, n, defaultPoolKeys)
		}
	}
}

// loginDayCount is identifier's count from ip in l's day window at now: what
// the attackers in these tests are assumed to know, so as to play their
// best.
func loginDayCount(l *loginLimiter, identifier, ip string, now time.Time) int {
	p := &l.windows[1]
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.keys.entries[loginKey(identifier, ip)]
	if e == nil || now.Sub(e.starts[0]) >= loginLimits[1].window {
		return 0
	}
	return e.counts[0]
}

// loginFlushAttack runs, for one day, the attack review measured against
// plain LRU eviction: k IPv4 hosts each guess at one account until the day's
// guesses are spent, then together send the pools' cap of fresh
// identifiers, perKey attempts each, so that under LRU their keys for the
// account are evicted and counted afresh; and repeat. Time moves in
// five-minute steps, at the limits' pace. It returns each host's guesses.
func loginFlushAttack(l *loginLimiter, k, perKey int) []int {
	attempt := loginFrom(l)
	host := func(h int) string { return fmt.Sprintf("198.18.%d.%d", h>>8, h&255) }
	fiveLimit, dayLimit := loginLimits[0].limit, loginLimits[1].limit
	start := time.Unix(1_000_000, 0)
	guesses := make([]int, k)
	fresh, flushed, flushing := 0, 0, false
	for step := time.Duration(0); step < loginLimits[1].window; step += loginLimits[0].window {
		now := start.Add(step)
		if !flushing {
			done := 0
			for h := range k {
				// A new step is a new five-minute window. A refusal here is
				// the host's own client limit, which flushing may have
				// spent: wait for the next step.
				for n := 0; n < fiveLimit && loginDayCount(l, "victim.test", host(h), now) < dayLimit; n++ {
					if !attempt(host(h), "victim.test", now) {
						break
					}
					guesses[h]++
				}
				if loginDayCount(l, "victim.test", host(h), now) >= dayLimit {
					done++
				}
			}
			if done == k {
				flushing, flushed = true, 0
			}
		}
		if flushing {
			for h := 0; h < k && flushed < defaultPoolKeys; h++ {
				// Until the host's own ceiling refuses it.
			key:
				for flushed < defaultPoolKeys {
					id := fmt.Sprintf("flush-%d.test", fresh)
					for range perKey {
						if !attempt(host(h), id, now) {
							break key
						}
					}
					fresh++
					flushed++
				}
			}
			if flushed >= defaultPoolKeys {
				flushing = false
			}
		}
	}
	return guesses
}

// The day pool evicts hot keys last, so hosts working together can't flush a
// guesser's key out with fresh identifiers and start its day's count again.
// Under plain LRU the same attack gets every host several times the day's
// guesses. Nor can they with two attempts per identifier, which a low hotAt
// would make hot.
func TestLoginDayPoolResistsFlushing(t *testing.T) {
	const hosts = 10
	dayLimit := loginLimits[1].limit

	var lru []int
	func() {
		defer func(hotAt int) { loginDayHotAt = hotAt }(loginDayHotAt)
		loginDayHotAt = 0
		lru = loginFlushAttack(&loginLimiter{}, hosts, 1)
	}()
	if slices.Min(lru) < 2*dayLimit {
		t.Fatalf("under plain LRU, the attack got %v guesses for its hosts, want at least %d each: the attack is not testing anything", lru, 2*dayLimit)
	}

	for _, perKey := range []int{1, 2} {
		got := loginFlushAttack(&loginLimiter{}, hosts, perKey)
		for h, n := range got {
			if n != dayLimit {
				t.Fatalf("%d hosts flushing the pools, %d attempts per fresh identifier: host %d got %d guesses at one account in a day (all: %v), want exactly %d (plain LRU, one attempt each: %d to %d)",
					hosts, perKey, h, n, got, dayLimit, slices.Min(lru), slices.Max(lru))
			}
		}
	}
}

// loginPollutionAttack runs, for two days, the attack review found against
// cold-first eviction. One IPv6 /48 sends fresh identifiers, perKey
// attempts each, as fast as the client limits allow, from as many /64s as it
// takes: at 30 attempts each it fills the day pool with hot keys. One IPv4
// host guesses at one account and stops one short of hot, so that, once
// the pool has few cold keys left, the /48's next fresh identifiers push its
// key out and its day's count starts again. Each key the /48 sends gives
// the guesser a turn. Time moves in five-minute steps. It returns the
// guesses on the second day, and the attempts the /48 got through on the
// two days.
func loginPollutionAttack(l *loginLimiter, perKey int) (guesses, sent int) {
	attempt := loginFrom(l)
	const guesser, victim = "198.18.0.1", "victim.test"
	fiveLimit, day := loginLimits[0].limit, loginLimits[1].window
	start := time.Unix(1_000_000, 0)
	fresh := 0
	subnet, fromSubnet := 0, 0 // the /64 sending, and what it has sent
	for step := time.Duration(0); step < 2*day; step += loginLimits[0].window {
		now := start.Add(step)
		// A new step is a new five-minute window for the guesser.
		stepGuesses := 0
		guess := func() {
			for stepGuesses < fiveLimit && loginDayCount(l, victim, guesser, now) < loginDayHotAt-1 {
				if !attempt(guesser, victim, now) {
					return
				}
				stepGuesses++
				if step >= day {
					guesses++
				}
			}
		}
		// pollute sends one fresh identifier's attempts, and reports false
		// once the /48 is out of budget for now: a /64 that has sent
		// nothing yet is refused.
		pollute := func() bool {
			for {
				id := fmt.Sprintf("fill-%d.test", fresh)
				fresh++
				complete := true
				for range perKey {
					if !attempt(fmt.Sprintf("2001:db8:1:%x::1", subnet&0xffff), id, now) {
						complete = false
						break
					}
					fromSubnet++
					sent++
				}
				if complete {
					return true
				}
				if fromSubnet == 0 {
					return false
				}
				subnet, fromSubnet = subnet+1, 0
			}
		}
		for {
			guess()
			if !pollute() {
				break
			}
		}
		guess()
	}
	return guesses, sent
}

// One /48 can't fill the day pool with hot keys within a day, so a guesser
// who stays one short of hot is not pushed out cheaply and gets no more than
// one who plays straight: the day's 300. With the /48 limited only every five
// minutes, it filled the pool in about ten hours, and the guesser got the
// five-minute limit's 8640 a day.
func TestLoginDayPoolResistsPollution(t *testing.T) {
	dayLimit := loginLimits[1].limit
	for _, perKey := range []int{loginDayHotAt, 1} {
		guesses, sent := loginPollutionAttack(&loginLimiter{}, perKey)
		if guesses > dayLimit {
			t.Errorf("a /48 sending %d attempts in two days, %d per fresh identifier, while one IPv4 host stays one short of hot at one account: the host got %d guesses on the second day, want at most the day limit, %d",
				sent, perKey, guesses, dayLimit)
		}
		t.Logf("%d per fresh identifier: %d attempts from the /48 in two days, %d guesses on the second day", perKey, sent, guesses)
	}
}
