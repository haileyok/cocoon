package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/oauth/constants"
)

// setLimit changes one of the OAuth limits for a test.
func setLimit(t *testing.T, l *rateLimit, limit int) {
	t.Helper()
	old := l.limit
	l.limit = limit
	t.Cleanup(func() { l.limit = old })
}

// limitsServer has a clock that the returned function moves.
func limitsServer(t *testing.T) (*Server, *testAccount, func(time.Duration)) {
	t.Helper()
	s, account := endpointTestServer(t)
	now := time.Now()
	s.limitClock = func() time.Time { return now }
	return s, account, func(d time.Duration) { now = now.Add(d) }
}

// parFrom pushes a valid request from ip, for cc or, if that is nil, for a public client.
func parFrom(t *testing.T, s *Server, ip string, cc *confidentialClient, edit func(url.Values)) *httptest.ResponseRecorder {
	t.Helper()
	redirect := "http://127.0.0.1/"
	if cc != nil {
		redirect = "https://example.com/callback"
	}
	form, _ := url.ParseQuery(parForm(redirect))
	if cc != nil {
		form.Set("client_id", cc.id)
		form.Set("client_assertion_type", constants.ClientAssertionTypeJwtBearer)
		form.Set("client_assertion", cc.assertion(t, nil))
	}
	if edit != nil {
		edit(form)
	}
	r := httptest.NewRequest(http.MethodPost, "/oauth/par", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("DPoP", newTestDpopProof(t, s, http.MethodPost, "https://"+testHostname+"/oauth/par", nil))
	r.RemoteAddr = ip + ":1234"
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	return w
}

func wantPars(t *testing.T, n int, par func() *httptest.ResponseRecorder) {
	t.Helper()
	for i := range n {
		if w := par(); w.Code != http.StatusCreated {
			t.Fatalf("request %d of %d: %d %s", i+1, n, w.Code, w.Body.String())
		}
	}
}

// wantLimited checks that a request is refused as over any limit of the OAuth endpoints.
func wantLimited(t *testing.T, what string, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "60" ||
		strings.TrimSpace(w.Body.String()) != `{"error":"invalid_request","error_description":"Rate Limit Exceeded"}` {
		t.Fatalf("%s: %d %q %s, want 429 with Retry-After", what, w.Code, w.Header().Get("Retry-After"), w.Body.String())
	}
}

// An app with a server has all its users sign in from one address, far more than 30 a minute.
func TestParFromAnAppsServer(t *testing.T) {
	s, _, _ := limitsServer(t)
	cc := newConfidentialClient(t)
	wantPars(t, 200, func() *httptest.ResponseRecorder { return parFrom(t, s, "198.51.100.1", cc, nil) })
}

// Whoever can't prove a key is counted by address, wherever in the minute, and whatever
// client it claims to be.
func TestParLimitForPublicClients(t *testing.T) {
	s, _, wait := limitsServer(t)
	n := 0
	public := func(ip string) func() *httptest.ResponseRecorder {
		return func() *httptest.ResponseRecorder {
			n++
			return parFrom(t, s, ip, nil, func(f url.Values) {
				f.Set("client_id", "http://localhost?"+url.Values{"redirect_uri": {fmt.Sprintf("http://127.0.0.1/%d", n)}}.Encode())
				f.Set("redirect_uri", fmt.Sprintf("http://127.0.0.1/%d", n))
			})
		}
	}
	wantPars(t, 30, public("198.51.100.1"))
	wantLimited(t, "one more", public("198.51.100.1")())
	wantPars(t, 1, public("198.51.100.2"))
	// An app that proves its key doesn't pay for its neighbours.
	cc := newConfidentialClient(t)
	wantPars(t, 1, func() *httptest.ResponseRecorder { return parFrom(t, s, "198.51.100.1", cc, nil) })
	// Claiming to be that app, without its key, is refused, and not as a public client.
	if w := parFrom(t, s, "198.51.100.3", cc, func(f url.Values) { f.Del("client_assertion"); f.Del("client_assertion_type") }); w.Code == http.StatusCreated {
		t.Errorf("a client with a key got through without it: %d %s", w.Code, w.Body.String())
	}
	wait(time.Minute)
	wantPars(t, 1, public("198.51.100.1"))
}

// An app that proves its key is counted by itself and by address: a domain gives anyone as
// many apps as they like.
func TestParLimitsForClientsWithAKey(t *testing.T) {
	setLimit(t, &parAddressLimit, 7)
	setLimit(t, &parClientLimit, 5)
	s, _, wait := limitsServer(t)
	one, two := newConfidentialClient(t), newConfidentialClient(t)
	from := func(ip string, cc *confidentialClient) func() *httptest.ResponseRecorder {
		return func() *httptest.ResponseRecorder { return parFrom(t, s, ip, cc, nil) }
	}
	wantPars(t, 5, from("198.51.100.1", one))
	wantLimited(t, "the app again", from("198.51.100.1", one)())
	wantLimited(t, "the app from elsewhere", from("198.51.100.2", one)())
	wantPars(t, 1, from("198.51.100.1", two)) // the seventh from there, with the one refused
	wantLimited(t, "another app from there", from("198.51.100.1", two)())
	wantPars(t, 4, from("198.51.100.2", two))
	wait(5 * time.Minute)
	wantPars(t, 1, from("198.51.100.1", one))
}

// Requests that nobody can use don't count for the app, or anyone could use up its share.
func TestParOfOthersDoesNotCountForTheClient(t *testing.T) {
	setLimit(t, &parClientLimit, 3)
	s, _, _ := limitsServer(t)
	cc := newConfidentialClient(t)
	assertion := cc.assertion(t, nil)
	again := func(f url.Values) { f.Set("client_assertion", assertion) }
	if w := parFrom(t, s, "198.51.100.1", cc, again); w.Code != http.StatusCreated {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	for range 5 { // who has seen a request and sends its assertion once more
		if w := parFrom(t, s, "198.51.100.9", cc, again); w.Code == http.StatusCreated || w.Code == http.StatusTooManyRequests {
			t.Fatalf("a used assertion: %d %s", w.Code, w.Body.String())
		}
	}
	wantPars(t, 2, func() *httptest.ResponseRecorder { return parFrom(t, s, "198.51.100.1", cc, nil) })
}

// What the requests from one address leave in the database has a limit too.
func TestParLimitCountsBytes(t *testing.T) {
	setLimit(t, &parBytesLimit, 100_000)
	s, _, wait := limitsServer(t)
	cc := newConfidentialClient(t)
	large := func(ip string) func() *httptest.ResponseRecorder {
		return func() *httptest.ResponseRecorder {
			return parFrom(t, s, ip, cc, func(f url.Values) { f.Set("state", strings.Repeat("a", 40_000)) })
		}
	}
	// The third is over the limit only with what it adds itself.
	wantPars(t, 3, large("198.51.100.1"))
	before := len(authorizationRequestIDs(t, s))
	wantLimited(t, "120 KB later", large("198.51.100.1")())
	wantLimited(t, "a small one", parFrom(t, s, "198.51.100.1", cc, nil))
	if n := len(authorizationRequestIDs(t, s)); n != before {
		t.Errorf("a refused request was stored: %d rows, before %d", n, before)
	}
	wantPars(t, 1, large("198.51.100.2"))
	wait(5 * time.Minute)
	wantPars(t, 50, func() *httptest.ResponseRecorder { return parFrom(t, s, "198.51.100.1", cc, nil) })
}
