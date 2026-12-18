package server

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// What a failed sign-in costs doesn't say whether there is such an account, or
// whether it has app passwords: not even to somebody who tries secrets that have
// the tag of one. (The time is nearly all of it hashing, so this counts hashes.)
func TestFailedSignInCostsTheSame(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, with *testAccount) {
		without := s.createTestAccount(t, "without.pds.test")
		down := s.createTestAccount(t, "down.pds.test")
		addAppPassword(t, s, with.Did, "app", false)
		ofDown := addAppPassword(t, s, down.Did, "app", false)
		if err := s.db.Client().Exec("UPDATE repos SET takedown_ref = 'test' WHERE did = ?", down.Did).Error; err != nil {
			t.Fatal(err)
		}
		const wrong = "aaaa-bbbb-cccc-dddd"
		if err := s.db.Client().Exec("UPDATE app_passwords SET tag = ? WHERE did = ?", appPasswordTag(with.Did, wrong), with.Did).Error; err != nil {
			t.Fatal(err)
		}
		queries := 0
		count := func(*gorm.DB) { queries++ }
		callbacks := watched(s.db.Client()).Callback()
		if err := errors.Join(callbacks.Query().After("gorm:query").Register("test:count", count),
			callbacks.Row().After("gorm:row").Register("test:count", count), callbacks.Raw().After("gorm:raw").Register("test:count", count)); err != nil {
			t.Fatal(err)
		}
		for _, shape := range []struct {
			name, password string
			hashes         int
		}{{"like an app password", wrong, 2}, {"like no app password", "wrong", 1}, {"nearly like an app password", "AAAA-bbbb-cccc-dddd", 1}} {
			want := 0
			for _, account := range []struct{ name, identifier, password string }{
				{"without app passwords", without.Handle, shape.password},
				{"with one of the same tag", with.Handle, shape.password},
				{"unknown", "nobody.pds.test", shape.password},
				{"taken down", down.Handle, shape.password},
				{"taken down, its own app password", down.Handle, ofDown},
			} {
				if account.password == ofDown && shape.hashes != 2 {
					continue
				}
				hashes := s.passwords.Hashed()
				queries = 0
				if code, body := logIn(s, account.identifier, account.password); code != http.StatusUnauthorized || body["message"] != "Invalid identifier or password" {
					t.Fatalf("%s, %s: %d %v", shape.name, account.name, code, body)
				}
				if got := s.passwords.Hashed() - hashes; got != shape.hashes {
					t.Errorf("%s, %s: %d hashes, want %d", shape.name, account.name, got, shape.hashes)
				}
				if want == 0 {
					want = queries
				}
				if queries != want || want == 0 {
					t.Errorf("%s, %s: %d queries, want %d", shape.name, account.name, queries, want)
				}
			}
		}
	})
}

// A sign-in that succeeds takes one hash, unless somebody's own password looks
// like an app password.
func TestSignInComparesWhatThePasswordLooksLike(t *testing.T) {
	eachSessionDB(t, func(t *testing.T, s *Server, acct *testAccount) {
		setPassword := func(did, pw string) {
			t.Helper()
			hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.MinCost)
			if err == nil {
				err = s.db.Client().Exec("UPDATE repos SET password = ? WHERE did = ?", string(hash), did).Error
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		app := addAppPassword(t, s, acct.Did, "app", false)
		shaped := s.createTestAccount(t, "shaped.pds.test")
		const own = "abcd-efgh-ijkl-mnop"
		setPassword(shaped.Did, own)
		both := s.createTestAccount(t, "both.pds.test")
		ofBoth := addAppPassword(t, s, both.Did, "app", false)
		setPassword(both.Did, ofBoth)
		for _, tc := range []struct {
			name, identifier, password, scope string
			hashes                            int
		}{
			{"the account's password", acct.Handle, acct.Password, accessScope, 1},
			{"an app password", acct.Handle, app, appPassScope, 1},
			{"the account's, like an app password", shaped.Handle, own, accessScope, 2},
			{"the account's, the same as an app password", both.Handle, ofBoth, appPassScope, 1},
		} {
			before := s.passwords.Hashed()
			sess := logInSession(t, s, tc.identifier, tc.password)
			if got := s.passwords.Hashed() - before; got != tc.hashes {
				t.Errorf("%s: %d hashes, want %d", tc.name, got, tc.hashes)
			}
			payload, err := base64.RawURLEncoding.DecodeString(strings.Split(sess.AccessToken, ".")[1])
			if err != nil || !strings.Contains(string(payload), `"scope":"`+tc.scope+`"`) {
				t.Errorf("%s: %s (%v), want the scope %s", tc.name, payload, err, tc.scope)
			}
		}
	})
}

// A client that gave up while its request waited costs no hash.
func TestSignInOfAClientThatIsGone(t *testing.T) {
	s, _ := setupRefreshTest(t)
	acct := s.createTestAccount(t, "gone.pds.test")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.server.createSession",
		strings.NewReader(`{"identifier":"`+acct.Handle+`","password":"`+acct.Password+`"}`)).WithContext(ctx)
	r.Header.Set("Content-Type", "application/json")
	before := s.passwords.Hashed()
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	if got := s.passwords.Hashed() - before; got != 0 || w.Code == http.StatusOK {
		t.Errorf("%d hashes, answer %d", got, w.Code)
	}
}
