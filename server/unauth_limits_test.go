package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/models"
	atcrypto "github.com/jcalabro/atmos/crypto"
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

// resetMailLog records the reset mail a server sends, in place of SMTP.
type resetMailLog struct {
	mu   sync.Mutex
	sent map[string][]string // mailbox -> codes, in order
}

func recordResetMail(s *Server) *resetMailLog {
	l := &resetMailLog{sent: map[string][]string{}}
	s.sendResetMail = func(email, handle, code string) error {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.sent[email] = append(l.sent[email], code)
		return nil
	}
	return l
}

// waitFor reports whether code is mailed to email within a few seconds.
func (l *resetMailLog) waitFor(email, code string) bool {
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		l.mu.Lock()
		sent := l.sent[email]
		l.mu.Unlock()
		for _, c := range sent {
			if c == code {
				return true
			}
		}
	}
	return false
}

func (l *resetMailLog) count(email string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.sent[email])
}

func resetCodeOf(t *testing.T, s *Server, did string) (string, time.Time) {
	t.Helper()
	repo, err := s.getRepoActorByDid(context.Background(), did)
	if err != nil {
		t.Fatal(err)
	}
	if repo.PasswordResetCode == nil || repo.PasswordResetCodeExpiresAt == nil {
		return "", time.Time{}
	}
	return *repo.PasswordResetCode, *repo.PasswordResetCodeExpiresAt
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

// refreshesCode reports whether a reset request issued or refreshed did's
// code, which it does exactly when it sends mail.
func refreshesCode(t *testing.T, s *Server, did string, request func() int) bool {
	t.Helper()
	sentinel := time.Now().UTC().Add(5 * time.Minute).Truncate(time.Second)
	if err := s.db.Exec(context.Background(), "UPDATE repos SET password_reset_code_expires_at = ? WHERE did = ? AND password_reset_code IS NOT NULL", nil, sentinel, did).Error; err != nil {
		t.Fatal(err)
	}
	if code := request(); code != 200 {
		t.Fatalf("request: %d, want 200", code)
	}
	code, expires := resetCodeOf(t, s, did)
	return code != "" && !expires.Equal(sentinel)
}

// Requests naming someone's address, from however many clients, can neither
// get them a 429 nor leave them without a usable code: a request refused for
// its IP costs the mailbox nothing; a mailbox is sent at most one mail every
// two minutes, and a request within that cooldown is answered 200, sends
// nothing and logs the mailbox hashed; and under sustained requests the
// mailbox always holds a mailed code that is still valid. Signing in avoids
// the mailbox limit altogether. Unknown addresses are answered the same way.
func TestRequestPasswordResetCannotLockOutVictim(t *testing.T) {
	s, victim := recoveryServer(t)
	mail := recordResetMail(s)
	var logs bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	now := time.Now()
	s.limitClock = func() time.Time { return now }
	const attacker = "203.0.113.7:4000"
	ip := 0
	fresh := func() string { ip++; return fmt.Sprintf("192.0.%d.%d:4000", 2+ip/250, ip%250) }

	// The attacker uses up its IP's budget, then keeps asking for the
	// victim's mailbox: every one is refused, and none counts against it.
	for i := range passwordResetLimits[0].limit {
		resetRequestFrom(s, attacker, fmt.Sprintf("filler%d@test.invalid", i))
	}
	for i := range 100 {
		if code := resetRequestFrom(s, attacker, victim.Email); code != http.StatusTooManyRequests {
			t.Fatalf("refused request %d: %d, want 429", i+1, code)
		}
	}
	if code := resetRequestFrom(s, "198.51.100.1:4000", victim.Email); code != 200 {
		t.Fatalf("victim after refused requests: %d, want 200", code)
	}
	issued, _ := resetCodeOf(t, s, victim.Did)
	if issued == "" {
		t.Fatal("refused requests used up the victim's mailbox: no code issued")
	}

	// Within two minutes of that mail, requests from fresh clients, for the
	// victim or an unknown address, get 200 and send nothing.
	for _, email := range []string{victim.Email, "nobody@test.invalid"} {
		for range 20 {
			if refreshesCode(t, s, victim.Did, func() int { return resetRequestFrom(s, fresh(), email) }) {
				t.Fatalf("%s: mail sent within the two-minute cooldown", email)
			}
		}
	}
	if !strings.Contains(logs.String(), "mailbox="+mailboxLogID(victim.Email)) || strings.Contains(logs.String(), victim.Email) {
		t.Fatalf("dropped mail not logged by hashed mailbox: %s", logs.String())
	}

	// A sustained attacker asks for the victim's address every minute, from
	// fresh clients, for two hours: past the code's fifteen-minute TTL and its
	// one-hour lifetime. A mail goes out every two minutes, so at every
	// moment the victim's mailbox holds a code that is still valid.
	for minute := 1; minute <= 120; minute++ {
		now = now.Add(time.Minute)
		if code := resetRequestFrom(s, fresh(), victim.Email); code != 200 {
			t.Fatalf("minute %d: %d, want 200", minute, code)
		}
		code, expires := resetCodeOf(t, s, victim.Did)
		if code == "" || !expires.After(now) {
			t.Fatalf("minute %d: the victim has no usable code (%q expires %v)", minute, code, expires)
		}
		if !mail.waitFor(victim.Email, code) {
			t.Fatalf("minute %d: the current code %q was never mailed", minute, code)
		}
	}
	// The code in the latest mail resets the password.
	latest, _ := resetCodeOf(t, s, victim.Did)
	if w := resetWithCode(s, latest); w.Code != 200 {
		t.Fatalf("reset with the latest mailed code: %d %s", w.Code, w.Body.String())
	}

	// Signed in, the victim is limited by account, not mailbox, and is sent
	// a code even in the cooldown.
	repo, err := s.getRepoActorByDid(context.Background(), victim.Did)
	if err != nil {
		t.Fatal(err)
	}
	c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.requestPasswordReset", `{}`, nil)
	c.Request().RemoteAddr = "198.51.100.4:4000"
	c.Set("repo", repo)
	sentBefore := mail.count(victim.Email)
	if err := s.handleServerRequestPasswordReset(c); err != nil || w.Code != 200 {
		t.Fatalf("signed-in request: %d %v %s", w.Code, err, w.Body.String())
	}
	if mail.count(victim.Email) != sentBefore+1 {
		t.Fatal("signed-in request sent no mail")
	}
}

// A resetPassword attempt must not reset the hourly reset-request counters:
// each limit family has its own pool, so one family's sweep can't drop
// another's keys.
func TestResetPasswordAttemptKeepsHourlyCounts(t *testing.T) {
	s, _ := recoveryServer(t)
	now := time.Now()
	s.limitClock = func() time.Time { return now }
	const client = "203.0.113.7:4000"
	for i := range passwordResetLimits[0].limit {
		if code := resetRequestFrom(s, client, fmt.Sprintf("nobody%d@test.invalid", i)); code != 200 {
			t.Fatalf("request %d: %d", i+1, code)
		}
	}
	now = now.Add(6 * time.Minute)
	r := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.server.resetPassword", strings.NewReader(`{"token":"WRONG-GUESS","password":"new-password"}`))
	r.Header.Set("Content-Type", "application/json")
	r.RemoteAddr = "198.51.100.77:4000"
	s.echo.ServeHTTP(httptest.NewRecorder(), r)
	if code := resetRequestFrom(s, client, "another@test.invalid"); code != http.StatusTooManyRequests {
		t.Fatalf("hourly limit after a resetPassword call 6 minutes later: %d, want 429", code)
	}
}

// Requests refused for their IP, or naming an address longer than a mailbox
// can be, add nothing to the limiter, however many distinct addresses they
// name.
func TestRequestPasswordResetRefusedRequestsAddNoKeys(t *testing.T) {
	s, _ := recoveryServer(t)
	const attacker = "203.0.113.7:4000"
	for i := range passwordResetLimits[0].limit {
		resetRequestFrom(s, attacker, fmt.Sprintf("filler%d@test.invalid", i))
	}
	keys := func() int { return s.unauthLimits.resetIP.len() + s.unauthLimits.resetMailbox.len() }
	before := keys()
	pad := strings.Repeat("a", 200)
	for i := range 500 {
		if code := resetRequestFrom(s, attacker, fmt.Sprintf("%s%d@test.invalid", pad, i)); code != http.StatusTooManyRequests {
			t.Fatalf("request %d: %d, want 429", i+1, code)
		}
	}
	if code := resetRequestFrom(s, "198.51.100.9:4000", strings.Repeat("a", 100*1024)+"@test.invalid"); code != http.StatusBadRequest {
		t.Fatalf("100 KiB address: %d, want 400", code)
	}
	if grown := keys() - before; grown != 0 {
		t.Fatalf("refused requests added %d limiter keys", grown)
	}
}

// Asking again while a code is unexpired sends the same code, so a later
// request can't make an earlier mail's code useless; but only for an hour
// after it was issued, so requests can't keep one code alive for good.
func TestRequestPasswordResetKeepsUnexpiredCode(t *testing.T) {
	s, account := recoveryServer(t)
	// Space the requests past the mailbox's two-minute cooldown.
	now := time.Now()
	s.limitClock = func() time.Time { now = now.Add(3 * time.Minute); return now }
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

	// An unexpired code issued over an hour ago is replaced too.
	old := requestRecoveryCode(t, s, account)
	if err := s.db.Exec(context.Background(), "UPDATE repos SET password_reset_code_issued_at = ? WHERE did = ?", nil, time.Now().UTC().Add(-maxResetCodeLifetime-time.Minute), account.Did).Error; err != nil {
		t.Fatal(err)
	}
	if fresh := requestRecoveryCode(t, s, account); fresh == old {
		t.Fatal("a code older than its lifetime was reused")
	}
}

// resetPassword attempts are limited per client IP, as in the reference PDS,
// so codes can't be guessed at will.
func TestResetPasswordLimitsAttempts(t *testing.T) {
	s, _ := recoveryServer(t)
	attempt := func(addr string) int {
		r := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.server.resetPassword", strings.NewReader(`{"token":"WRONG-GUESS","password":"new-password"}`))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = addr
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		return w.Code
	}
	for i := range resetPasswordLimits[0].limit {
		if code := attempt("203.0.113.7:4000"); code == http.StatusTooManyRequests {
			t.Fatalf("attempt %d limited early", i+1)
		}
	}
	if code := attempt("203.0.113.7:4000"); code != http.StatusTooManyRequests {
		t.Fatalf("attempt over the limit: %d, want 429", code)
	}
	if code := attempt("203.0.113.8:4000"); code == http.StatusTooManyRequests {
		t.Fatal("another client was limited")
	}
}

// Reset mail for requests without a session waits in a queue. While the mail
// server stalls there is one connection to it, however many ask, and one mail
// waiting for each address, so nobody can fill the queue by naming one address
// again and again.
func TestRequestPasswordResetMailIsBounded(t *testing.T) {
	s, _ := recoveryServer(t)
	s.smtpAddr = "127.0.0.1:1"
	dialled, release := make(chan struct{}, 1000), make(chan struct{})
	s.smtpDial = func(context.Context, string, string) (net.Conn, error) {
		dialled <- struct{}{}
		<-release // a mail server that stalls
		return nil, errors.New("no mail server")
	}
	now := time.Now()
	s.limitClock = func() time.Time { return now }
	const accounts, rounds = 3, resetMailQueueSize + 5
	var emails []string
	for i := range accounts {
		emails = append(emails, s.createTestAccount(t, fmt.Sprintf("mailbound%d.pds.test", i)).Email)
	}
	ask := func(client int, email string) {
		t.Helper()
		if code := resetRequestFrom(s, fmt.Sprintf("192.0.%d.%d:4000", client/250, client%250), email); code != 200 {
			t.Fatalf("a request for %s: %d, want 200", email, code)
		}
	}
	ask(0, emails[0])
	<-dialled // the sender is busy with the first mail from here on

	// Each round is past the pause that an address has between two mails.
	for round := 1; round <= rounds; round++ {
		now = now.Add(resetMailboxLimits[0].window + time.Second)
		ask(round, emails[0])
		if n := len(s.resetMail.mailboxes); n != 1 {
			t.Fatalf("%d requests for one address left %d mails waiting, want 1", round, n)
		}
	}
	for i, email := range emails[1:] {
		ask(rounds+1+i, email)
	}
	if n := len(s.resetMail.mailboxes); n != accounts {
		t.Errorf("%d mails wait, want one for each of %d addresses", n, accounts)
	}
	if n := len(dialled); n != 0 {
		t.Errorf("%d more connections while the first stalls, want none", n)
	}

	// Then each address gets its mail.
	close(release)
	for i := range accounts {
		select {
		case <-dialled:
		case <-time.After(5 * time.Second):
			t.Fatalf("%d mails sent after the first, want %d", i, accounts)
		}
	}
}

// The queue's one sender survives a send that fails or panics.
func TestMailQueueSurvivesFailures(t *testing.T) {
	var q mailQueue
	release := make(chan struct{})
	started := make(chan struct{})
	if !q.enqueue("blocker@test.invalid", func() { close(started); <-release }) {
		t.Fatal("first mail refused")
	}
	<-started
	if !q.enqueue("panics@test.invalid", func() { panic("smtp library bug") }) {
		t.Fatal("mail refused")
	}
	done := make(chan struct{})
	if !q.enqueue("after@test.invalid", func() { close(done) }) {
		t.Fatal("mail refused")
	}
	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the sender stopped after a panicking send")
	}
	// Once sent, a mailbox can be queued again.
	again := make(chan struct{})
	if !q.enqueue("panics@test.invalid", func() { close(again) }) {
		t.Fatal("mailbox still marked queued after its mail was sent")
	}
	select {
	case <-again:
	case <-time.After(5 * time.Second):
		t.Fatal("mail not sent")
	}
}

// An SMTP server that accepts and then says nothing can't hold the sender for
// good.
func TestSendMailTimesOut(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var conns []net.Conn
	var connsMu sync.Mutex
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			connsMu.Lock()
			conns = append(conns, c)
			connsMu.Unlock()
		}
	}()
	t.Cleanup(func() {
		connsMu.Lock()
		defer connsMu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})

	s := newTestServer(t)
	s.smtpAddr = ln.Addr().String()
	s.smtpTimeout = 200 * time.Millisecond
	result := make(chan error, 1)
	go func() { result <- s.sendPasswordReset("victim@test.invalid", "victim.test", "AAAAA-BBBBB") }()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("a silent server accepted the mail")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("send still waiting on a silent SMTP server after 5s")
	}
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
		rows[i] = models.ReservedKey{KeyDid: fmt.Sprintf("squatted-%05d", i), Did: &did, CreatedAt: time.Now().Add(-didReservationTTL - time.Hour)}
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
		{KeyDid: "kem-old", Did: &did, CreatedAt: time.Now().Add(-didReservationTTL - time.Hour)},
		{KeyDid: "kem-anonymous-old", CreatedAt: time.Now().Add(-didReservationTTL - time.Hour)},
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

// Concurrent reservations for one DID get one key and one row.
func TestReserveKemKeyConcurrentSameDID(t *testing.T) {
	s := newTestServer(t)
	const n = 8
	keys := make(chan string, n)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.reserveKemKey", `{"did":"did:web:racing.test"}`, nil)
			<-start
			if err := s.handleServerReserveKemKey(c); err != nil || w.Code != 200 {
				t.Errorf("reserve: %d %v %s", w.Code, err, w.Body.String())
				return
			}
			var out ServerReserveKemKeyResponse
			_ = json.Unmarshal(w.Body.Bytes(), &out)
			keys <- out.KemKey
		}()
	}
	close(start)
	wg.Wait()
	close(keys)
	distinct := map[string]bool{}
	for k := range keys {
		distinct[k] = true
	}
	if len(distinct) != 1 || countKemReservations(t, s) != 1 {
		t.Fatalf("%d keys handed out, %d rows stored, want 1 and 1", len(distinct), countKemReservations(t, s))
	}
}

// migratingAccount sets up s so that did, controlled by k, can call
// createAccount, with a DID document naming k and the PDS at pdsEndpoint.
func migratingAccount(t *testing.T, s *Server, did, pdsEndpoint string) *atcrypto.K256PrivateKey {
	t.Helper()
	s.attachPlcClient(t, newPlcTestServer(t))
	k, err := atcrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	pub := k.PublicKey()
	cache := identity.NewMemCache(10)
	if err := cache.PutDid("mover.pds.test", did); err != nil {
		t.Fatal(err)
	}
	if err := cache.PutDoc(did, &identity.DidDoc{
		Id:                  did,
		VerificationMethods: []identity.DidDocVerificationMethod{{Id: did + "#atproto", Type: "Multikey", Controller: did, PublicKeyMultibase: pub.Multibase()}},
		Service:             []identity.DidDocService{{Id: "#atproto_pds", Type: "AtprotoPersonalDataServer", ServiceEndpoint: pdsEndpoint}},
	}); err != nil {
		t.Fatal(err)
	}
	s.passport = identity.NewPassport(nil, cache)
	return k
}

func createMigratingAccount(t *testing.T, s *Server, did string, k *atcrypto.K256PrivateKey, password string) *httptest.ResponseRecorder {
	t.Helper()
	tok := mintServiceAuthToken(t, k.Bytes(), did, s.config.Did, "com.atproto.server.createAccount", time.Now().Add(time.Minute))
	body, _ := json.Marshal(map[string]string{"did": did, "handle": "mover.pds.test", "email": "mover@test.invalid", "password": password, "inviteCode": "mover-invite"})
	c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.createAccount", string(body), map[string]string{"authorization": "Bearer " + tok})
	if err := s.handleCreateAccount(c); err != nil {
		t.Fatal(err)
	}
	return w
}

// A DID-bound reservation lasts a week. When a migrating DID's document
// already names this PDS, the account must sign with the key the document
// names, so createAccount refuses, before spending an invite, if the
// reservation has expired (as the reference PDS does for a missing one) or
// holds another key (reserveSigningKey takes no session, so anyone can
// reserve for any DID). A DID still naming its old PDS migrates as usual,
// with a new key it publishes afterwards. An expiring DID reservation is
// logged.
func TestCreateAccountChecksReservationAgainstDidDoc(t *testing.T) {
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	const fresh = 3 * 24 * time.Hour
	expired := didReservationTTL + time.Hour
	for _, tc := range []struct {
		name     string
		age      time.Duration
		endpoint string
		otherKey bool // the reservation holds a key the document doesn't name
		refusal  string
	}{
		{"expired, document names this PDS", expired, "https://" + testHostname, false, "reserved signing key does not exist"},
		{"expired, document names the old PDS", expired, "https://old-pds.test", false, ""},
		{"unexpired", fresh, "https://" + testHostname, false, ""},
		{"unexpired, another key, document names this PDS", fresh, "https://" + testHostname, true, "reserved signing key does not match the DID document"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t)
			var logs bytes.Buffer
			s.logger = slog.New(slog.NewTextHandler(&logs, nil))
			s.config.RequireInvite = true
			s.insertInviteCode(t, "mover-invite", 3)
			k := migratingAccount(t, s, did, tc.endpoint)
			reserved := k
			if tc.otherKey {
				other, err := atcrypto.GenerateK256()
				if err != nil {
					t.Fatal(err)
				}
				reserved = other
			}
			d := did
			if err := s.db.Client().Create(&models.ReservedKey{KeyDid: reserved.PublicKey().DIDKey(), Did: &d, PrivateKey: reserved.Bytes(), CreatedAt: time.Now().Add(-tc.age)}).Error; err != nil {
				t.Fatal(err)
			}
			// Any reservation sweeps expired ones.
			c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.reserveSigningKey", `{}`, nil)
			if err := s.handleServerReserveSigningKey(c); err != nil || w.Code != 200 {
				t.Fatalf("sweep: %d %v", w.Code, err)
			}
			if logged := strings.Contains(logs.String(), "level=WARN") && strings.Contains(logs.String(), "expired unconsumed") && strings.Contains(logs.String(), did); logged != (tc.age == expired) {
				t.Fatalf("expiry logged=%v for a reservation %v old: %s", logged, tc.age, logs.String())
			}

			rec := createMigratingAccount(t, s, did, k, "correct-horse-battery-staple")
			exists, err := s.accountExists(context.Background(), did)
			if err != nil {
				t.Fatal(err)
			}
			if tc.refusal != "" {
				if rec.Code != 400 || exists || !strings.Contains(rec.Body.String(), tc.refusal) {
					t.Fatalf("want refusal %q: %d %s, exists=%v", tc.refusal, rec.Code, rec.Body.String(), exists)
				}
				if n := s.inviteRemaining(t, "mover-invite"); n != 3 {
					t.Fatalf("the refusal spent an invite use: %d remain", n)
				}
				return
			}
			if rec.Code != 200 {
				t.Fatalf("createAccount: %d %s", rec.Code, rec.Body.String())
			}
			repo := mustRepoActor(t, s, did)
			if kept := tc.age < didReservationTTL; kept != bytes.Equal(repo.SigningKey, k.Bytes()) {
				t.Fatalf("reservation kept=%v but account key matches it=%v", kept, !kept)
			}
			if n := s.inviteRemaining(t, "mover-invite"); n != 2 {
				t.Fatalf("%d invite uses remain after signup, want 2", n)
			}
		})
	}
}

// A createAccount that fails after reading the KEM reservation leaves it for
// the next attempt, which consumes it.
func TestCreateAccountKeepsKemReservationOnFailure(t *testing.T) {
	const did = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"
	s := newTestServer(t)
	k := migratingAccount(t, s, did, "https://old-pds.test")
	code, resp := reserveKem(t, s, `{"did":"`+did+`"}`)
	if code != 200 {
		t.Fatalf("reserve kem: %d %s", code, resp)
	}
	if err := s.db.Exec(t.Context(), "INSERT INTO invite_codes (code, did, remaining_use_count) VALUES ('mover-invite', 'admin', 1)", nil).Error; err != nil {
		t.Fatal(err)
	}
	// The database refuses the account, after the keys are chosen.
	if err := s.db.Client().Exec("CREATE TRIGGER refuse BEFORE INSERT ON repos BEGIN SELECT RAISE(ABORT, 'disk full'); END").Error; err != nil {
		t.Fatal(err)
	}
	if rec := createMigratingAccount(t, s, did, k, "correct-horse-battery-staple"); rec.Code != 500 {
		t.Fatalf("expected the database's refusal: %d %s", rec.Code, rec.Body.String())
	}
	if err := s.db.Client().Exec("DROP TRIGGER refuse").Error; err != nil {
		t.Fatal(err)
	}
	if n := countKemReservations(t, s); n != 1 {
		t.Fatalf("failed createAccount removed the KEM reservation: %d rows", n)
	}
	if rec := createMigratingAccount(t, s, did, k, "correct-horse-battery-staple"); rec.Code != 200 {
		t.Fatalf("createAccount: %d %s", rec.Code, rec.Body.String())
	}
	if n := countKemReservations(t, s); n != 0 {
		t.Fatalf("consumed KEM reservation kept: %d rows", n)
	}
}

// While one mail waits, another for the same mailbox replaces it. They carry
// the same code, except that a code an hour old is replaced by the request
// that finds it: the mail that waited then took the dead code to the mailbox,
// and the new code was never sent.
func TestMailQueueSendsTheLatestMail(t *testing.T) {
	var q mailQueue
	busy, sent := make(chan struct{}), make(chan string, 10)
	if !q.enqueue("first@test.invalid", func() { <-busy; sent <- "first" }) {
		t.Fatal("not queued")
	}
	for _, code := range []string{"old", "new"} {
		if !q.enqueue("victim@test.invalid", func() { sent <- code }) {
			t.Errorf("the mail with the %s code was not queued", code)
		}
	}
	q.enqueue("last@test.invalid", func() { sent <- "last" })
	close(busy)
	var got []string
	for len(got) == 0 || got[len(got)-1] != "last" {
		got = append(got, <-sent)
	}
	if want := []string{"first", "new", "last"}; !slices.Equal(got, want) {
		t.Errorf("sent %v, want %v", got, want)
	}
}
