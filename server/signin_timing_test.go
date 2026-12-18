package server

import (
	"net/url"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Neither the answer to a failed sign-in nor the time it takes says whether
// there is such an account, or what kind: each compares a password hash.
func TestSigninFailuresLookAlike(t *testing.T) {
	// As costly as the hashes that accounts get, which the test accounts' are not.
	const cost = 10
	if got, err := bcrypt.Cost([]byte(unknownAccountHash)); err != nil || got != cost {
		t.Fatalf("an unknown account's hash costs %d (%v), want %d", got, err, cost)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("right-password"), cost)
	if err != nil {
		t.Fatal(err)
	}

	s, acct := recoveryServer(t)
	s.loadTemplates()
	takenDown := s.createTestAccount(t, "down.pds.test")
	app := s.createTestAccount(t, "app.pds.test")
	mailed := s.createTestAccount(t, "mailed.pds.test")
	addTestTOTP(t, s, app.Did)
	s.setTwoFactor(t, mailed.Did, "ABCDE-FGHIJ", time.Now().Add(time.Hour))
	for _, q := range []struct {
		query string
		arg   string
	}{
		{"UPDATE repos SET password = ?", string(hash)},
		{"UPDATE repos SET takedown_ref = 'test' WHERE did = ?", takenDown.Did},
	} {
		if err := s.db.Exec(t.Context(), q.query, nil, q.arg).Error; err != nil {
			t.Fatal(err)
		}
	}

	tries := []struct{ name, username, password string }{
		{"wrong password", acct.Handle, "wrong"},
		{"blank password", acct.Handle, ""},
		{"taken-down account", takenDown.Handle, "wrong"},
		{"account with an authenticator app", app.Handle, "wrong"},
		{"account with emailed codes", mailed.Handle, "wrong"},
		{"unknown handle", "nobody.pds.test", "wrong"},
		{"unknown DID", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "wrong"},
		{"unknown email", "nobody@pds.test", "wrong"},
	}
	took := make([]time.Duration, len(tries))
	differs := func(d time.Duration) bool { return d < took[0]*2/3 || d > took[0]*3/2 }
	var location, page string
	// The fastest try counts, since other programs only ever add time. They can
	// hold up all of them, so in doubt there are more.
	for round := 0; round < 2 || round < 20 && slices.ContainsFunc(took, differs); round++ {
		for i, try := range tries {
			s.loginLimits = loginLimiter{}
			start := time.Now()
			w := sameOriginPost(s, nil, "/account/signin", url.Values{"username": {try.username}, "password": {try.password}})
			if d := time.Since(start); round == 0 || d < took[i] {
				took[i] = d
			}
			shown := browserDo(s, sessionCookieFrom(s, w, nil), "GET", "/account/signin", nil).Body.String()
			if location == "" {
				location, page = w.Header().Get("Location"), shown
			}
			if w.Code != 303 || w.Header().Get("Location") != location || shown != page {
				t.Errorf("%s: got %d %s %s\nwant what a wrong password gets: %s %s", try.name, w.Code, w.Header().Get("Location"), shown, location, page)
			}
		}
	}
	for i, try := range tries {
		if differs(took[i]) {
			t.Errorf("%s was refused in %v, a wrong password in %v", try.name, took[i], took[0])
		}
	}
}
