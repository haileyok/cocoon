package server

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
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
		return s.allowDeleteAccount(e.NewContext(r, nil))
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
