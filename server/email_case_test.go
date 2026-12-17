package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/labstack/echo/v4"
)

func TestEmailsAreCaseInsensitive(t *testing.T) {
	s := newTestServer(t)
	s.attachPlcClient(t, newPlcTestServer(t))
	s.echo = echo.New()
	s.echo.Validator = newTestValidator()
	s.addRoutes()
	ctx := context.Background()

	acct, code, body := createAccountWithRecoveryKey(t, s, map[string]any{
		"handle": "mixed.pds.test", "email": "Mixed.Case@Example.COM", "password": "correct-horse-battery-staple",
	})
	if code != http.StatusOK {
		t.Fatalf("createAccount: %d %s", code, body)
	}
	repo, err := s.getRepoActorByDid(ctx, acct.Did)
	if err != nil {
		t.Fatal(err)
	}
	if repo.Email != "mixed.case@example.com" {
		t.Fatalf("stored email %q, want it lowercased", repo.Email)
	}

	// The same address in another case is the same address.
	if _, code, body := createAccountWithRecoveryKey(t, s, map[string]any{
		"handle": "another.pds.test", "email": "MIXED.case@example.com", "password": "correct-horse-battery-staple",
	}); code != http.StatusBadRequest || !strings.Contains(body, `"message":"Email already taken: MIXED.case@example.com"`) {
		t.Fatalf("second account with the same email: %d %s", code, body)
	}
	for _, email := range []string{"mixed.case@example.com", "MIXED.CASE@EXAMPLE.COM"} {
		if r, err := s.getRepoActorByEmail(ctx, email); err != nil || r.Repo.Did != acct.Did {
			t.Errorf("lookup %q: %v", email, err)
		}
	}

	// And signs in, however it's typed.
	in, _ := json.Marshal(map[string]string{"identifier": "Mixed.CASE@example.com", "password": acct.Password})
	if w := serve(s, http.MethodPost, "/xrpc/com.atproto.server.createSession", string(in), nil); w.Code != 200 {
		t.Fatalf("createSession by email: %d %s", w.Code, w.Body.String())
	}
}

func bodyErrorName(body string) string {
	var b struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal([]byte(body), &b)
	return b.Error
}

// Accounts created before emails were lowercased on write are migrated.
func TestNormalizeStoredEmails(t *testing.T) {
	s := newTestServer(t)
	ctx := context.Background()
	set := func(did, email string) {
		t.Helper()
		if err := s.db.Exec(ctx, "UPDATE repos SET email = ? WHERE did = ?", nil, email, did).Error; err != nil {
			t.Fatal(err)
		}
	}
	plain := s.createTestAccount(t, "plain.pds.test")
	set(plain.Did, "Plain@Example.com")
	taken := s.createTestAccount(t, "taken.pds.test")
	set(taken.Did, "dup@example.com")
	clash := s.createTestAccount(t, "clash.pds.test")
	set(clash.Did, "Dup@Example.com")
	first := s.createTestAccount(t, "first.pds.test")
	set(first.Did, "Twin@Example.com")
	second := s.createTestAccount(t, "second.pds.test")
	set(second.Did, "TWIN@example.com")

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	for range 2 { // and running it again changes nothing
		if err := normalizeStoredEmails(s.db.Client(), logger); err != nil {
			t.Fatal(err)
		}
	}
	for did, want := range map[string]string{
		plain.Did:  "plain@example.com",
		taken.Did:  "dup@example.com",
		clash.Did:  "Dup@Example.com", // would collide with taken's: left as is
		first.Did:  "twin@example.com",
		second.Did: "TWIN@example.com", // would collide with first's once lowercased
	} {
		r, err := s.getRepoActorByDid(ctx, did)
		if err != nil {
			t.Fatal(err)
		}
		if r.Email != want {
			t.Errorf("%s: email %q, want %q", did, r.Email, want)
		}
	}
}

// An address longer than maxEmailBytes is refused when creating an account or
// changing an account's address, as an invalid one is: the validator's email
// rule has no length bound, and no mailbox has a longer address. One at the
// bound is accepted.
func TestEmailLengthIsBounded(t *testing.T) {
	s := newTestServer(t)
	s.attachPlcClient(t, newPlcTestServer(t))
	email := func(c string, n int) string { return strings.Repeat(c, n-len("@example.com")) + "@example.com" }
	// What precedes the @ has a limit of its own, 64 bytes.
	domain := strings.Repeat("a", 64) + "@" + strings.Repeat(strings.Repeat("b", 60)+".", 3)
	domain += strings.Repeat("c", maxEmailBytes-len(domain))

	if _, code, body := createAccountWithRecoveryKey(t, s, map[string]any{
		"handle": "long.pds.test", "email": domain + "x", "password": "correct-horse-battery-staple",
	}); code != http.StatusBadRequest || !strings.Contains(body, "This email address is not supported") {
		t.Fatalf("createAccount with a %d-byte email: %d %s, want 400", len(domain)+1, code, body)
	}
	if _, code, body := createAccountWithRecoveryKey(t, s, map[string]any{
		"handle": "bound.pds.test", "email": domain, "password": "correct-horse-battery-staple",
	}); code != http.StatusOK {
		t.Fatalf("createAccount with a %d-byte email: %d %s, want 200", len(domain), code, body)
	}

	acct := s.createTestAccount(t, "change.pds.test")
	update := func(addr string) *httptest.ResponseRecorder {
		t.Helper()
		c, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.updateEmail", fmt.Sprintf(`{"email":%q}`, addr), nil)
		c.Set("repo", mustRepoActor(t, s, acct.Did))
		c.Set("credentialKind", credentialLegacyAccess)
		if err := s.handleServerUpdateEmail(c); err != nil {
			t.Fatal(err)
		}
		return rec
	}
	long, atBound := email("b", maxEmailBytes+1), email("b", maxEmailBytes)
	if w := update(long); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "This email address is not supported") {
		t.Fatalf("updateEmail to a %d-byte email: %d %s, want 400 and the invalid-address message", len(long), w.Code, w.Body.String())
	}
	if got := mustRepoActor(t, s, acct.Did).Repo.Email; got == long {
		t.Fatal("updateEmail stored the over-long address")
	}
	if w := update(atBound); w.Code != http.StatusOK {
		t.Fatalf("updateEmail to a %d-byte email: %d %s, want 200", len(atBound), w.Code, w.Body.String())
	}
}
