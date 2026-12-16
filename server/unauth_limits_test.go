package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/domodwyer/mailyak/v3"
	"github.com/haileyok/cocoon/models"
)

func resetRequestFrom(s *Server, remoteAddr, email string) int {
	body, _ := json.Marshal(map[string]string{"email": email})
	r := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.server.requestPasswordReset", strings.NewReader(string(body)))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = remoteAddr
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	return w.Code
}

// One client can ask for at most 15 resets an hour, whatever addresses it
// names, as in the reference PDS.
func TestRequestPasswordResetLimitsPerIP(t *testing.T) {
	s, _ := recoveryServer(t)
	for i := range passwordResetLimits[0].limit {
		if code := resetRequestFrom(s, "203.0.113.7:4000", fmt.Sprintf("nobody%d@test.invalid", i)); code != 200 {
			t.Fatalf("request %d: %d, want 200", i+1, code)
		}
	}
	if code := resetRequestFrom(s, "203.0.113.7:4000", "another@test.invalid"); code != http.StatusTooManyRequests {
		t.Fatalf("request over the limit: %d, want 429", code)
	}
	if code := resetRequestFrom(s, "203.0.113.8:4000", "another@test.invalid"); code != 200 {
		t.Fatalf("other client: %d, want 200", code)
	}
}

// One mailbox gets at most 15 reset requests an hour, however many clients
// ask, and an address with no account is limited the same way as one with an
// account, so the limit doesn't reveal which addresses have accounts.
func TestRequestPasswordResetLimitsPerMailbox(t *testing.T) {
	s, account := recoveryServer(t)
	for _, email := range []string{account.Email, "nobody@test.invalid"} {
		for i := range passwordResetLimits[0].limit {
			addr := fmt.Sprintf("198.51.100.%d:4000", i)
			// The address is matched however it is cased.
			asked := email
			if i%2 == 1 {
				asked = strings.ToUpper(email)
			}
			if code := resetRequestFrom(s, addr, asked); code != 200 {
				t.Fatalf("%s request %d: %d, want 200", email, i+1, code)
			}
		}
		if code := resetRequestFrom(s, "198.51.100.200:4000", email); code != http.StatusTooManyRequests {
			t.Fatalf("%s over the limit: %d, want 429", email, code)
		}
	}
}

// Asking again while a code is unexpired sends the same code, so a later
// request can't make an earlier mail's code useless.
func TestRequestPasswordResetKeepsUnexpiredCode(t *testing.T) {
	s, account := recoveryServer(t)
	first := requestRecoveryCode(t, s, account)
	if again := requestRecoveryCode(t, s, account); again != first {
		t.Fatalf("second request replaced the code: %s, then %s", first, again)
	}
	if w := resetWithCode(s, first); w.Code != 200 {
		t.Fatalf("first mail's code: %d %s", w.Code, w.Body.String())
	}

	// Once a code has expired, a request issues a new one.
	stale := requestRecoveryCode(t, s, account)
	if err := s.db.Exec(context.Background(), "UPDATE repos SET password_reset_code_expires_at = ? WHERE did = ?", nil, time.Now().UTC().Add(-time.Minute), account.Did).Error; err != nil {
		t.Fatal(err)
	}
	if fresh := requestRecoveryCode(t, s, account); fresh == stale {
		t.Fatal("an expired code was reused")
	}
}

// Reset mail for requests without a session waits in a bounded queue: a mail
// server that stalls holds up one sender, not a goroutine per request.
func TestRequestPasswordResetMailIsBounded(t *testing.T) {
	s, _ := recoveryServer(t)
	s.mail = mailyak.New("127.0.0.1:1", smtp.PlainAuth("", "u", "p", "127.0.0.1"))
	s.mailLk = &sync.Mutex{}
	// Hold the mail lock, as a slow SMTP send would.
	s.mailLk.Lock()
	unlocked := false
	defer func() {
		if !unlocked {
			s.mailLk.Unlock()
		}
	}()

	const accounts, perAccount = 10, 10
	var emails []string
	for i := range accounts {
		emails = append(emails, s.createTestAccount(t, fmt.Sprintf("mailbound%d.pds.test", i)).Email)
	}
	before := runtime.NumGoroutine()
	for i := range accounts * perAccount {
		addr := fmt.Sprintf("192.0.2.%d:4000", i)
		if code := resetRequestFrom(s, addr, emails[i%accounts]); code != 200 {
			t.Fatalf("request %d: %d, want 200", i+1, code)
		}
	}
	if grown := runtime.NumGoroutine() - before; grown > 5 {
		t.Fatalf("%d goroutines left waiting to send mail for %d requests", grown, accounts*perAccount)
	}
	s.mailLk.Unlock()
	unlocked = true
}

func reserveFrom(s *Server, path, remoteAddr, body string) int {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = remoteAddr
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, r)
	return w.Code
}

// reserveSigningKey and reserveKemKey take no session, so each client may
// only make so many reservations.
func TestReserveKeysLimitPerIP(t *testing.T) {
	for name, path := range map[string]string{"signing": "/xrpc/com.atproto.server.reserveSigningKey", "kem": "/xrpc/com.atproto.server.reserveKemKey"} {
		t.Run(name, func(t *testing.T) {
			s, _ := endpointTestServer(t)
			for i := range keyReservationLimits[0].limit {
				if code := reserveFrom(s, path, "203.0.113.7:4000", fmt.Sprintf(`{"did":"did:web:limit%d.test"}`, i)); code != 200 {
					t.Fatalf("reservation %d: %d, want 200", i+1, code)
				}
			}
			if code := reserveFrom(s, path, "203.0.113.7:4000", `{"did":"did:web:over.test"}`); code != http.StatusTooManyRequests {
				t.Fatalf("reservation over the limit: %d, want 429", code)
			}
			if code := reserveFrom(s, path, "203.0.113.8:4000", `{"did":"did:web:over.test"}`); code != 200 {
				t.Fatalf("other client: %d, want 200", code)
			}
		})
	}
}

// Reservations for made-up DIDs that nobody consumes expire, so they can't
// fill the pool for good.
func TestReserveSigningKeyExpiresDIDReservationsAtCapacity(t *testing.T) {
	s := newTestServer(t)
	rows := make([]models.ReservedKey, maxReservedSigningKeys)
	for i := range rows {
		did := fmt.Sprintf("did:web:squatter%05d.test", i)
		rows[i] = models.ReservedKey{KeyDid: fmt.Sprintf("squatted-%05d", i), Did: &did, CreatedAt: time.Now().Add(-reservationTTL - time.Hour)}
	}
	if err := s.db.Client().CreateInBatches(rows, 200).Error; err != nil {
		t.Fatal(err)
	}
	c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.reserveSigningKey", `{"did":"did:web:migrating.test"}`, nil)
	if err := s.handleServerReserveSigningKey(c); err != nil || w.Code != 200 {
		t.Fatalf("reservation with the pool full of expired ones: %d %v %s", w.Code, err, w.Body.String())
	}
	if n := countReservations(t, s, "1 = 1"); n != 1 {
		t.Fatalf("%d reservations remain, want only the new one", n)
	}
}

func countKemReservations(t *testing.T, s *Server) int64 {
	t.Helper()
	var count int64
	if err := s.db.Client().Model(&models.ReservedKemKey{}).Count(&count).Error; err != nil {
		t.Fatal(err)
	}
	return count
}

func reserveKem(t *testing.T, s *Server, body string) (int, string) {
	t.Helper()
	c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.reserveKemKey", body, nil)
	if err := s.handleServerReserveKemKey(c); err != nil {
		t.Fatal(err)
	}
	return w.Code, w.Body.String()
}

func TestReserveKemKeyRejectsInvalidDID(t *testing.T) {
	for _, body := range []string{`{"did":"not-a-did"}`, `{"did":"did:web:` + strings.Repeat("a", 2041) + `"}`, `{"did":3}`, `[]`} {
		t.Run(body, func(t *testing.T) {
			s := newTestServer(t)
			if code, resp := reserveKem(t, s, body); code != 400 {
				t.Fatalf("invalid input: %d %s", code, resp)
			}
			if n := countKemReservations(t, s); n != 0 {
				t.Fatal("invalid input created a reservation")
			}
		})
	}
}

// KEM key reservations expire like signing key reservations, and the pool is
// capped, so unauthenticated requests can't grow the table without bound.
func TestReserveKemKeyExpiryAndCapacity(t *testing.T) {
	s := newTestServer(t)
	did := "did:web:old.test"
	if err := s.db.Client().Create(&[]models.ReservedKemKey{
		{KeyDid: "kem-old", Did: &did, CreatedAt: time.Now().Add(-reservationTTL - time.Hour)},
		{KeyDid: "kem-anonymous-old", CreatedAt: time.Now().Add(-reservationTTL - time.Hour)},
	}).Error; err != nil {
		t.Fatal(err)
	}
	if code, resp := reserveKem(t, s, `{}`); code != 200 {
		t.Fatalf("reserve: %d %s", code, resp)
	}
	if n := countKemReservations(t, s); n != 1 {
		t.Fatalf("expired KEM reservations kept: %d rows", n)
	}

	rows := make([]models.ReservedKemKey, maxReservedKemKeys-1)
	for i := range rows {
		d := fmt.Sprintf("did:web:kem%05d.test", i)
		rows[i] = models.ReservedKemKey{KeyDid: fmt.Sprintf("kem-%05d", i), Did: &d, CreatedAt: time.Now().Add(-time.Hour)}
	}
	if err := s.db.Client().CreateInBatches(rows, 200).Error; err != nil {
		t.Fatal(err)
	}
	// The pool is full of live reservations for DIDs: the anonymous one gives
	// way, then new reservations are refused, but existing ones still answer.
	if code, resp := reserveKem(t, s, `{"did":"did:web:new0.test"}`); code != 200 {
		t.Fatalf("anonymous eviction: %d %s", code, resp)
	}
	if code, _ := reserveKem(t, s, `{"did":"did:web:new1.test"}`); code != http.StatusServiceUnavailable {
		t.Fatalf("over capacity: %d, want 503", code)
	}
	if n := countKemReservations(t, s); n != maxReservedKemKeys {
		t.Fatalf("%d KEM reservations, want %d", n, maxReservedKemKeys)
	}
	code, resp := reserveKem(t, s, `{"did":"did:web:kem00000.test"}`)
	if code != 200 || !strings.Contains(resp, "kem-00000") {
		t.Fatalf("existing reservation at capacity: %d %s", code, resp)
	}
}
