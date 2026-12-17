package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/haileyok/cocoon/models"
	"golang.org/x/crypto/bcrypt"
)

func deleteAccountFrom(s *Server, remoteAddr, did, password, token string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(ComAtprotoServerDeleteAccountRequest{Did: did, Password: password, Token: token})
	r := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.server.deleteAccount", strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = remoteAddr
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	return w
}

// setDeleteCode stores code in upper case, as the server does.
func setDeleteCode(t *testing.T, s *Server, did, code string) {
	t.Helper()
	if err := s.db.Client().Model(&models.Repo{}).Where("did = ?", did).Updates(map[string]any{
		"account_delete_code": strings.ToUpper(code), "account_delete_code_expires_at": time.Now().Add(time.Hour),
	}).Error; err != nil {
		t.Fatal(err)
	}
}

func accountExists(t *testing.T, s *Server, did string) bool {
	t.Helper()
	var n int64
	if err := s.db.Client().Model(&models.Repo{}).Where("did = ?", did).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n == 1
}

// Guessing an account's password through deleteAccount is limited like
// createSession, and shares its per-identifier count.
func TestDeleteAccountPasswordGuessLimit(t *testing.T) {
	s, acct := endpointTestServer(t)
	setDeleteCode(t, s, acct.Did, "confirm")
	const attacker = "203.0.113.7:4000"

	for i := range loginLimits[0].limit {
		if w := deleteAccountFrom(s, attacker, acct.Did, "wrong-password", "confirm"); w.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d %s, want 401", i+1, w.Code, w.Body.String())
		}
	}
	if w := deleteAccountFrom(s, attacker, acct.Did, "wrong-password", "confirm"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("attempt over the limit: %d, want 429", w.Code)
	}
	// The guesses count against createSession for the same identifier too.
	if code := createSessionFrom(s, attacker, "", acct.Did, acct.Password); code != http.StatusTooManyRequests {
		t.Fatalf("createSession after deleteAccount guesses: %d, want 429", code)
	}
	if !accountExists(t, s, acct.Did) {
		t.Fatal("account deleted")
	}
}

// Every deleteAccount call counts against a per-IP limit of 50 in five
// minutes, as in the reference PDS, whichever DID it names.
func TestDeleteAccountIPLimit(t *testing.T) {
	s, acct := endpointTestServer(t)
	const attacker = "203.0.113.7:4000"

	for i := range deleteAccountLimit {
		did := "did:plc:" + strings.Repeat("a", 20) + string(rune('a'+i%26)) + string(rune('a'+i/26))
		if w := deleteAccountFrom(s, attacker, did, "pw", "tok"); w.Code == http.StatusTooManyRequests {
			t.Fatalf("call %d limited early", i+1)
		}
	}
	if w := deleteAccountFrom(s, attacker, acct.Did, "wrong-password", "tok"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("call over the limit: %d, want 429", w.Code)
	}
	// Another client is unaffected.
	if w := deleteAccountFrom(s, "203.0.113.8:4000", acct.Did, "wrong-password", "tok"); w.Code != http.StatusUnauthorized {
		t.Fatalf("other client: %d %s, want 401", w.Code, w.Body.String())
	}
}

// A failed password or token check never waits for the account's repository
// write lock, so guesses can't stall the owner's writes.
func TestDeleteAccountVerifiesBeforeRepoLock(t *testing.T) {
	s, acct := endpointTestServer(t)
	setDeleteCode(t, s, acct.Did, "confirm")

	unlock := s.lockRepoWrite(acct.Did)
	defer unlock()

	for _, tc := range []struct {
		name, password, token string
		want                  int
	}{
		{"wrong password", "wrong-password", "confirm", http.StatusUnauthorized},
		{"wrong token", acct.Password, "nope", http.StatusBadRequest},
	} {
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { done <- deleteAccountFrom(s, "203.0.113.7:4000", acct.Did, tc.password, tc.token) }()
		select {
		case w := <-done:
			if w.Code != tc.want {
				t.Fatalf("%s: %d %s, want %d", tc.name, w.Code, w.Body.String(), tc.want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: request waited on the repository write lock", tc.name)
		}
	}
}

// As in the reference PDS, a taken-down account can't be deleted, even with
// a deletion code issued before the takedown.
func TestDeleteAccountRefusesTakenDown(t *testing.T) {
	s, acct, _ := takedownTestServer(t)
	setDeleteCode(t, s, acct.Did, "confirm")
	setTakedown(t, s, acct.Did, true, "")

	w := deleteAccountFrom(s, "203.0.113.7:4000", acct.Did, acct.Password, "confirm")
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "AccountTakedown") {
		t.Fatalf("delete taken-down account: %d %s, want 401 AccountTakedown", w.Code, w.Body.String())
	}
	if !accountExists(t, s, acct.Did) {
		t.Fatal("taken-down account deleted")
	}
}

// A takedown that lands after the handler's check but before the deletion
// commits rolls the deletion back.
func TestDeleteAccountRefusesTakedownDuringDelete(t *testing.T) {
	s, acct, _ := takedownTestServer(t)
	setDeleteCode(t, s, acct.Did, "confirm")
	if err := s.db.Client().Exec(`CREATE TRIGGER takedown_mid_delete BEFORE DELETE ON actors BEGIN UPDATE repos SET takedown_ref = 'race' WHERE did = OLD.did; END`).Error; err != nil {
		t.Fatal(err)
	}

	w := deleteAccountFrom(s, "203.0.113.7:4000", acct.Did, acct.Password, "confirm")
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "AccountTakedown") {
		t.Fatalf("delete during takedown: %d %s, want 401 AccountTakedown", w.Code, w.Body.String())
	}
	if !accountExists(t, s, acct.Did) {
		t.Fatal("account deleted despite takedown")
	}
	var actors int64
	if err := s.db.Client().Model(&models.Actor{}).Where("did = ?", acct.Did).Count(&actors).Error; err != nil {
		t.Fatal(err)
	}
	if actors != 1 {
		t.Fatal("deletion not rolled back")
	}
}

// The owner can still delete their account.
func TestDeleteAccountSucceeds(t *testing.T) {
	s, acct, _ := takedownTestServer(t)
	setDeleteCode(t, s, acct.Did, "confirm")
	if w := deleteAccountFrom(s, "203.0.113.7:4000", acct.Did, acct.Password, "confirm"); w.Code != http.StatusOK {
		t.Fatalf("delete account: %d %s", w.Code, w.Body.String())
	}
	if accountExists(t, s, acct.Did) {
		t.Fatal("account not deleted")
	}
}

// waitForDeleteOnRepoLock waits until a deleteAccount request is blocked in
// lockRepoWrite, that is, has passed its unlocked checks.
func waitForDeleteOnRepoLock(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	buf := make([]byte, 1<<22)
	for time.Now().Before(deadline) {
		n := runtime.Stack(buf, true)
		for _, g := range bytes.Split(buf[:n], []byte("\n\n")) {
			if bytes.Contains(g, []byte("(*Server).lockRepoWrite")) && bytes.Contains(g, []byte("(*Server).handleServerDeleteAccount")) {
				return
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("deleteAccount never waited on the repository lock")
}

// Changes made while a verified deletion waits for the repository lock are
// caught by the re-check under the lock, before the transaction starts.
func TestDeleteAccountRechecksUnderLock(t *testing.T) {
	newHash, err := bcrypt.GenerateFromPassword([]byte("new-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change string
		args   []any
		want   int
		body   string
	}{
		{"password reset", "UPDATE repos SET password = ? WHERE did = ?", []any{string(newHash)}, http.StatusUnauthorized, "Invalid did or password"},
		{"new deletion code", "UPDATE repos SET account_delete_code = ? WHERE did = ?", []any{"fresh"}, http.StatusBadRequest, "InvalidToken"},
		// setRepoTakedown holds the repository lock while it applies one.
		{"takedown", "UPDATE repos SET takedown_ref = ? WHERE did = ?", []any{"admin"}, http.StatusUnauthorized, "AccountTakedown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, acct, _ := takedownTestServer(t)
			setDeleteCode(t, s, acct.Did, "confirm")
			// Reaching the actors DELETE fails with 500, so only the
			// re-check under the lock can produce the wanted answer.
			if err := s.db.Client().Exec(`CREATE TRIGGER reached_tx BEFORE DELETE ON actors BEGIN SELECT RAISE(ABORT, 'reached transaction'); END`).Error; err != nil {
				t.Fatal(err)
			}

			// Release the lock even if the test fails while holding it, so
			// the request goroutine isn't left blocked.
			var once sync.Once
			unlock := s.lockRepoWrite(acct.Did)
			release := func() { once.Do(unlock) }
			defer release()
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- deleteAccountFrom(s, "203.0.113.7:4000", acct.Did, acct.Password, "confirm") }()
			waitForDeleteOnRepoLock(t)
			if err := s.db.Client().Exec(tc.change, append(tc.args, acct.Did)...).Error; err != nil {
				t.Fatal(err)
			}
			release()

			w := <-done
			if w.Code != tc.want || !strings.Contains(w.Body.String(), tc.body) {
				t.Fatalf("got %d %s, want %d %s", w.Code, w.Body.String(), tc.want, tc.body)
			}
			if !accountExists(t, s, acct.Did) {
				t.Fatal("account deleted")
			}
		})
	}
}

// Password resets and new deletion codes don't take the repository lock, so
// one can land after the re-check. The final DELETE matches only the checked
// password and code, and the deletion rolls back with the matching error.
func TestDeleteAccountFinalDeleteMatchesCheckedState(t *testing.T) {
	for _, tc := range []struct {
		name, trigger string
		want          int
		body          string
	}{
		{"password reset", "UPDATE repos SET password = 'changed' WHERE did = OLD.did", http.StatusUnauthorized, "Invalid did or password"},
		{"new deletion code", "UPDATE repos SET account_delete_code = 'fresh' WHERE did = OLD.did", http.StatusBadRequest, "InvalidToken"},
		{"takedown", "UPDATE repos SET takedown_ref = 'race' WHERE did = OLD.did", http.StatusUnauthorized, "AccountTakedown"},
		{"row removed", "DELETE FROM repos WHERE did = OLD.did", http.StatusBadRequest, "account not found"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, acct, _ := takedownTestServer(t)
			setDeleteCode(t, s, acct.Did, "confirm")
			if err := s.db.Client().Exec(`CREATE TRIGGER mid_delete BEFORE DELETE ON actors BEGIN ` + tc.trigger + `; END`).Error; err != nil {
				t.Fatal(err)
			}
			w := deleteAccountFrom(s, "203.0.113.7:4000", acct.Did, acct.Password, "confirm")
			if w.Code != tc.want || !strings.Contains(w.Body.String(), tc.body) {
				t.Fatalf("got %d %s, want %d %s", w.Code, w.Body.String(), tc.want, tc.body)
			}
			var actors int64
			if err := s.db.Client().Model(&models.Actor{}).Where("did = ?", acct.Did).Count(&actors).Error; err != nil {
				t.Fatal(err)
			}
			if actors != 1 || !accountExists(t, s, acct.Did) {
				t.Fatal("deletion not rolled back")
			}
		})
	}
}
