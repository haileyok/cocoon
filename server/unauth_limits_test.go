package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/smtp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/domodwyer/mailyak/v3"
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

// Requests naming someone's address, from however many clients, can neither
// get them a 429 nor stop their reset: a request refused for its IP costs the
// mailbox nothing, a mailbox over its limit is answered 200 and sent nothing
// more, a code already sent stays valid, and signing in avoids the mailbox
// limit altogether. Unknown addresses are answered the same way.
func TestRequestPasswordResetCannotLockOutVictim(t *testing.T) {
	s, victim := recoveryServer(t)
	mail := recordResetMail(s)
	const attacker = "203.0.113.7:4000"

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

	// Now from many addresses, past the mailbox's hourly limit.
	for _, email := range []string{victim.Email, "nobody@test.invalid"} {
		for i := range passwordResetLimits[0].limit + 5 {
			if code := resetRequestFrom(s, fmt.Sprintf("192.0.2.%d:4000", i), email); code != 200 {
				t.Fatalf("%s request %d from a fresh client: %d, want 200", email, i+1, code)
			}
		}
	}
	// Past its limit, the mailbox's code is no longer refreshed or re-sent...
	if err := s.db.Exec(context.Background(), "UPDATE repos SET password_reset_code_expires_at = ? WHERE did = ?", nil, time.Now().UTC().Add(5*time.Minute), victim.Did).Error; err != nil {
		t.Fatal(err)
	}
	_, before := resetCodeOf(t, s, victim.Did)
	if code := resetRequestFrom(s, "198.51.100.2:4000", strings.ToUpper(victim.Email)); code != 200 {
		t.Fatalf("victim with the mailbox over its limit: %d, want 200", code)
	}
	if code, after := resetCodeOf(t, s, victim.Did); code != issued || !after.Equal(before) {
		t.Fatalf("a request past the mailbox's limit changed its code: %s %v -> %s %v", issued, before, code, after)
	}
	// ...but the code already sent still resets the password.
	if w := resetWithCode(s, issued); w.Code != 200 {
		t.Fatalf("reset with the code already sent: %d %s", w.Code, w.Body.String())
	}

	// Signed in, the victim is limited by account, not mailbox, and is sent
	// a code.
	repo, err := s.getRepoActorByDid(context.Background(), victim.Did)
	if err != nil {
		t.Fatal(err)
	}
	c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.requestPasswordReset", `{}`, nil)
	c.Request().RemoteAddr = "198.51.100.3:4000"
	c.Set("repo", repo)
	sentBefore := mail.count(victim.Email)
	if err := s.handleServerRequestPasswordReset(c); err != nil || w.Code != 200 {
		t.Fatalf("signed-in request: %d %v %s", w.Code, err, w.Body.String())
	}
	if mail.count(victim.Email) != sentBefore+1 {
		t.Fatal("signed-in request sent no mail")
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
	keys := func() int { return s.unauthLimits.windows[0].keys() + s.unauthLimits.windows[1].keys() }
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

// A limiter window tracks at most maxKeys live keys: a new key is refused once
// it is full, keys already tracked carry on, and finished windows make room.
func TestWindowLimiterCapsKeys(t *testing.T) {
	var l windowLimiter
	now := time.Now()
	for i := range 3 {
		if !l.takeBounded(fmt.Sprint(i), time.Minute, 10, 3, now) {
			t.Fatalf("key %d refused below the cap", i)
		}
	}
	if l.takeBounded("new", time.Minute, 10, 3, now) {
		t.Fatal("a new key was tracked past the cap")
	}
	if !l.takeBounded("0", time.Minute, 10, 3, now) {
		t.Fatal("a tracked key was refused at the cap")
	}
	if !l.takeBounded("new", time.Minute, 10, 3, now.Add(2*time.Minute)) {
		t.Fatal("finished windows did not make room")
	}
	if l.keys() != 1 {
		t.Fatalf("%d keys tracked after the sweep, want 1", l.keys())
	}
}

// Asking again while a code is unexpired sends the same code, so a later
// request can't make an earlier mail's code useless; but only for an hour
// after it was issued, so requests can't keep one code alive for good.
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

// The queue's one sender survives a send that fails or panics, and holds at
// most one message per mailbox.
func TestMailQueueSurvivesFailuresAndDropsDuplicates(t *testing.T) {
	var q mailQueue
	release := make(chan struct{})
	started := make(chan struct{})
	if !q.enqueue("blocker@test.invalid", func() { close(started); <-release }) {
		t.Fatal("first mail refused")
	}
	<-started
	if !q.enqueue("dup@test.invalid", func() { panic("smtp library bug") }) {
		t.Fatal("mail refused")
	}
	if q.enqueue("DUP@test.invalid", func() {}) {
		t.Fatal("a second mail for a mailbox already queued was accepted")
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
	if !q.enqueue("dup@test.invalid", func() { close(again) }) {
		t.Fatal("mailbox still marked queued after its mail was sent")
	}
	select {
	case <-again:
	case <-time.After(5 * time.Second):
		t.Fatal("mail not sent")
	}
}

// An SMTP server that accepts and then says nothing can't hold the sender,
// and mailLk with it, for good.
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
	s.mail = mailyak.New(ln.Addr().String(), nil)
	s.mailLk = &sync.Mutex{}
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
	body, _ := json.Marshal(map[string]string{"did": did, "handle": "mover.pds.test", "email": "mover@test.invalid", "password": password})
	c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.createAccount", string(body), map[string]string{"authorization": "Bearer " + tok})
	if err := s.handleCreateAccount(c); err != nil {
		t.Fatal(err)
	}
	return w
}

// A DID-bound reservation lasts a week. Once it has expired, createAccount
// must not hand a DID whose document already names this PDS a new signing
// key the document doesn't name; it refuses, as the reference PDS does for a
// missing reservation. A DID still naming its old PDS migrates as usual,
// with a new key it publishes afterwards.
func TestCreateAccountAfterReservationExpires(t *testing.T) {
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	for _, tc := range []struct {
		name     string
		age      time.Duration
		endpoint string
		want     int
	}{
		{"expired, document names this PDS", didReservationTTL + time.Hour, "https://" + testHostname, 400},
		{"expired, document names the old PDS", didReservationTTL + time.Hour, "https://old-pds.test", 200},
		{"unexpired", 3 * 24 * time.Hour, "https://" + testHostname, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t)
			k := migratingAccount(t, s, did, tc.endpoint)
			d := did
			if err := s.db.Client().Create(&models.ReservedKey{KeyDid: k.PublicKey().DIDKey(), Did: &d, PrivateKey: k.Bytes(), CreatedAt: time.Now().Add(-tc.age)}).Error; err != nil {
				t.Fatal(err)
			}
			// Any reservation sweeps expired ones.
			c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.reserveSigningKey", `{}`, nil)
			if err := s.handleServerReserveSigningKey(c); err != nil || w.Code != 200 {
				t.Fatalf("sweep: %d %v", w.Code, err)
			}

			rec := createMigratingAccount(t, s, did, k, "correct-horse-battery-staple")
			if rec.Code != tc.want {
				t.Fatalf("createAccount: %d %s, want %d", rec.Code, rec.Body.String(), tc.want)
			}
			exists, err := s.accountExists(context.Background(), did)
			if err != nil {
				t.Fatal(err)
			}
			if tc.want != 200 {
				if exists || !strings.Contains(rec.Body.String(), "reserved signing key does not exist") {
					t.Fatalf("refusal: exists=%v body=%s", exists, rec.Body.String())
				}
				return
			}
			repo := mustRepoActor(t, s, did)
			if kept := tc.age < didReservationTTL; kept != bytes.Equal(repo.SigningKey, k.Bytes()) {
				t.Fatalf("reservation kept=%v but account key matches it=%v", kept, !kept)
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
	// bcrypt refuses passwords over 72 bytes, after the keys are chosen.
	if rec := createMigratingAccount(t, s, did, k, strings.Repeat("x", 73)); rec.Code != 500 {
		t.Fatalf("expected the password-hashing failure: %d %s", rec.Code, rec.Body.String())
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
