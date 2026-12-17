package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/models"
)

func serveJSON(s *Server, path, body string) (int, map[string]any) {
	w := serve(s, http.MethodPost, path, body, nil)
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

// logIn calls createSession and returns the status and body. extra is more
// members for the request, such as `"authFactorToken":"x"`.
func logIn(s *Server, identifier, password string, extra ...string) (int, map[string]any) {
	members := append([]string{fmt.Sprintf(`"identifier":%q,"password":%q`, identifier, password)}, extra...)
	return serveJSON(s, "/xrpc/com.atproto.server.createSession", "{"+strings.Join(members, ",")+"}")
}

func expectError(t *testing.T, what string, code int, body map[string]any, wantCode int, name, message string) {
	t.Helper()
	if code != wantCode || body["error"] != name || body["message"] != message {
		t.Errorf("%s: %d %v, want %d %s %q", what, code, body, wantCode, name, message)
	}
}

// Signing in fails the same way whether the account or the password is wrong,
// and not as a malformed request does.
func TestCreateSessionWrongCredentials(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		for what, c := range map[string][2]string{
			"wrong password":              {acct.Handle, "wrong"},
			"wrong password with DID":     {acct.Did, "wrong"},
			"wrong password with email":   {acct.Email, "wrong"},
			"unknown handle":              {"nobody.pds.test", acct.Password},
			"unknown DID":                 {"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", acct.Password},
			"unknown email":               {"nobody@pds.test", acct.Password},
			"identifier of no known kind": {"!", acct.Password},
			"identifier of absurd length": {strings.Repeat("a", 3000), acct.Password},
		} {
			code, body := logIn(s, c[0], c[1])
			expectError(t, what, code, body, 401, "AuthenticationRequired", "Invalid identifier or password")
		}
		code, body := logIn(s, acct.Handle, "")
		expectError(t, "an empty password", code, body, 401, "AuthenticationRequired", "Invalid identifier or password")
		code, body = serveJSON(s, "/xrpc/com.atproto.server.createSession", `{"identifier":"x"}`)
		expectError(t, "no password", code, body, 400, "InvalidRequest", `Missing required key "password" at $`)
		code, body = logIn(s, acct.Handle, strings.Repeat("a", 513))
		expectError(t, "a password no account can have", code, body, 401, "AuthenticationRequired", "Password too long. Consider resetting your password.")
		if code, body := logIn(s, acct.Handle, acct.Password); code != 200 {
			t.Fatalf("the right password: %d %v", code, body)
		}
	})
}

// How long a refusal takes doesn't say whether the account exists: both
// compare a password hash.
func TestCreateSessionUnknownAccountTakesAsLong(t *testing.T) {
	s, _ := setupRefreshTest(t)
	acct := s.createTestAccount(t, "timing.pds.test")
	best := func(identifier string) time.Duration {
		least := time.Hour
		for range 5 {
			start := time.Now()
			logIn(s, identifier, "wrong")
			least = min(least, time.Since(start))
		}
		return least
	}
	// The test account's hash is cheaper than a real one, so this only shows
	// that an unknown account costs a comparison.
	if known, unknown := best(acct.Handle), best("nobody.pds.test"); unknown < known {
		t.Fatalf("an unknown account was refused in %v, a known one in %v", unknown, known)
	}
}

func TestCreateSessionSecondFactorAnswers(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		// Without two-factor sign-in, no code is right.
		code, body := logIn(s, acct.Handle, acct.Password, `"authFactorToken":"ABCDE-FGHIJ"`)
		expectError(t, "a code the account doesn't use", code, body, 400, "InvalidToken", "Token is invalid")
		if code, body := logIn(s, acct.Handle, acct.Password, `"authFactorToken":""`); code != 200 {
			t.Fatalf("an empty code: %d %v", code, body)
		}

		mustExec(t, s, "UPDATE repos SET two_factor_type = ? WHERE did = ?", models.TwoFactorTypeEmail, acct.Did)
		code, body = logIn(s, acct.Handle, "wrong", `"authFactorToken":"ABCDE-FGHIJ"`)
		expectError(t, "a wrong password with a code", code, body, 401, "AuthenticationRequired", "Invalid identifier or password")

		s.setTwoFactor(t, acct.Did, "ABCDE-FGHIJ", time.Now().Add(time.Minute))
		code, body = logIn(s, acct.Handle, acct.Password, `"authFactorToken":"KKKKK-KKKKK"`)
		expectError(t, "a wrong code", code, body, 400, "InvalidToken", "Token is invalid")
		// People type codes as they like.
		if code, body := logIn(s, acct.Handle, acct.Password, `"authFactorToken":"abcde-fghij"`); code != 200 || body["emailAuthFactor"] != true {
			t.Fatalf("the code in lower case: %d %v", code, body)
		}
		s.setTwoFactor(t, acct.Did, "ABCDE-FGHIJ", time.Now().Add(-time.Minute))
		code, body = logIn(s, acct.Handle, acct.Password, `"authFactorToken":"ABCDE-FGHIJ"`)
		expectError(t, "an old code", code, body, 400, "ExpiredToken", "Token is expired")
	})
}

// The client shows its code box for AuthFactorTokenRequired. The message says
// where to find the code.
func TestCreateSessionAsksForSecondFactor(t *testing.T) {
	s, _ := setupRefreshTest(t)
	mailed := s.createTestAccount(t, "mailed.pds.test")
	mustExec(t, s, "UPDATE repos SET two_factor_type = ? WHERE did = ?", models.TwoFactorTypeEmail, mailed.Did)
	code, body := logIn(s, mailed.Handle, mailed.Password)
	expectError(t, "mailed code", code, body, 401, "AuthFactorTokenRequired", "A sign in code has been sent to your email address")
	if s.twoFactorCode(t, mailed.Did) == nil {
		t.Error("no code was made")
	}

	app := s.createTestAccount(t, "app.pds.test")
	if err := s.db.Create(context.Background(), &models.TwoFactorCredential{Did: app.Did, Type: models.TwoFactorCredentialTOTP, Secret: []byte("secret")}, nil).Error; err != nil {
		t.Fatal(err)
	}
	code, body = logIn(s, app.Handle, app.Password)
	expectError(t, "authenticator app", code, body, 401, "AuthFactorTokenRequired", "Enter the code from your authenticator app or security key, or a backup code")
	if s.twoFactorCode(t, app.Did) != nil {
		t.Error("made a code to mail for an account with an authenticator app")
	}
}
