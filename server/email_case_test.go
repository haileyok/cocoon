package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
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
		"handle": "other.pds.test", "email": "MIXED.case@example.com", "password": "correct-horse-battery-staple",
	}); code != http.StatusBadRequest || bodyErrorName(body) != "EmailNotAvailable" {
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
