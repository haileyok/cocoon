package server

import (
	"fmt"
	"net/url"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// accountHashCost is how costly the hashes are that accounts get. The test
// accounts' are cheaper.
const accountHashCost = 10

// Neither the answer to a failed sign-in nor the time it takes says whether
// there is such an account, or what kind: each compares a password hash.
func TestSigninFailuresLookAlike(t *testing.T) {
	if got, err := bcrypt.Cost([]byte(unknownAccountHash)); err != nil || got != accountHashCost {
		t.Fatalf("an unknown account's hash costs %d (%v), want %d", got, err, accountHashCost)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("right-password"), accountHashCost)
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
	names := make([]string, len(tries))
	for i, try := range tries {
		names[i] = try.name
	}
	var location, page string
	expectSameTime(t, names, func(i int) time.Duration {
		try := tries[i]
		s.loginLimits = loginLimiter{}
		start := time.Now()
		w := sameOriginPost(s, nil, "/account/signin", url.Values{"username": {try.username}, "password": {try.password}})
		took := time.Since(start)
		shown := browserDo(s, sessionCookieFrom(s, w, nil), "GET", "/account/signin", nil).Body.String()
		if location == "" {
			location, page = w.Header().Get("Location"), shown
		}
		if w.Code != 303 || w.Header().Get("Location") != location || shown != page {
			t.Errorf("%s: got %d %s %s\nwant what a wrong password gets: %s %s", try.name, w.Code, w.Header().Get("Location"), shown, location, page)
		}
		return took
	})
}

// The same for createSession. A password that looks like an app password is
// compared twice, whether or not there is an account and however many app
// passwords it has.
func TestCreateSessionFailuresLookAlike(t *testing.T) {
	s, _ := setupRefreshTest(t)
	acct := s.createTestAccount(t, "plain.pds.test")
	takenDown := s.createTestAccount(t, "down.pds.test")
	apps := s.createTestAccount(t, "apps.pds.test")
	hash, err := bcrypt.GenerateFromPassword([]byte("right-password"), accountHashCost)
	if err != nil {
		t.Fatal(err)
	}
	mustExec(t, s, "UPDATE repos SET password = ?", string(hash))
	mustExec(t, s, "UPDATE repos SET takedown_ref = 'test' WHERE did = ?", takenDown.Did)
	const guess = "aaaa-bbbb-cccc-dddd"
	for i := range 5 {
		addAppPassword(t, s, apps.Did, fmt.Sprint("app", i), false)
	}
	mustExec(t, s, "UPDATE app_passwords SET password_hash = ?", string(hash))
	tagged := s.createTestAccount(t, "tagged.pds.test")
	addAppPassword(t, s, tagged.Did, "app", false)
	mustExec(t, s, "UPDATE repos SET password = ? WHERE did = ?", string(hash), tagged.Did)
	mustExec(t, s, "UPDATE app_passwords SET password_hash = ?, tag = ? WHERE did = ?", string(hash), appPasswordTag(tagged.Did, guess), tagged.Did)

	for shape, password := range map[string]string{"any password": "wrong", "one like an app password": guess} {
		t.Run(shape, func(t *testing.T) {
			tries := [][2]string{
				{"wrong password", acct.Handle},
				{"account with several app passwords", apps.Handle},
				{"account with an app password of the same tag", tagged.Handle},
				{"taken-down account", takenDown.Handle},
				{"unknown handle", "nobody.pds.test"},
				{"unknown DID", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"},
				{"unknown email", "nobody@pds.test"},
			}
			names := make([]string, len(tries))
			for i, try := range tries {
				names[i] = try[0]
			}
			expectSameTime(t, names, func(i int) time.Duration {
				s.loginLimits = loginLimiter{}
				start := time.Now()
				code, body := logIn(s, tries[i][1], password)
				took := time.Since(start)
				expectError(t, names[i], code, body, 401, "AuthenticationRequired", "Invalid identifier or password")
				return took
			})
		})
	}
}

// expectSameTime does each of the named things in turn, by its index, and fails
// if one of them takes a third less than the first, or half as long again.
func expectSameTime(t *testing.T, names []string, do func(i int) time.Duration) {
	t.Helper()
	took := make([]time.Duration, len(names))
	differs := func(d time.Duration) bool { return d < took[0]*2/3 || d > took[0]*3/2 }
	// The fastest try counts, since other programs only ever add time. They can
	// hold up all of them, so in doubt there are more.
	for round := 0; round < 2 || round < 20 && slices.ContainsFunc(took, differs); round++ {
		for i := range names {
			if d := do(i); round == 0 || d < took[i] {
				took[i] = d
			}
		}
	}
	for i, name := range names {
		t.Logf("%s: %v", name, took[i])
		if differs(took[i]) {
			t.Errorf("%s was refused in %v, a %s in %v", name, took[i], names[0], took[0])
		}
	}
}
