package server

import (
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"sync"
	"time"

	"github.com/labstack/echo/v4"
)

// Password reset request limits per client IP, as in the reference PDS's
// requestPasswordReset: 15 an hour and 50 a day.
var passwordResetLimits = []rateLimit{
	{time.Hour, 15},
	{24 * time.Hour, 50},
}

// resetMailboxLimits bound the reset mail one mailbox is sent: one every two
// minutes. A request within the cooldown still succeeds but sends nothing.
// There is deliberately no hourly or daily window: each mail's code is valid
// for ten minutes, so while requests keep coming, one is sent every couple of
// minutes and the mailbox always holds a usable code. A longer window would
// let requests naming someone's address leave them with an expired code and
// no new mail until it ended.
var resetMailboxLimits = []rateLimit{
	{2 * time.Minute, 1},
}

// resetPasswordLimits are the reference PDS's limits on resetPassword: 50
// attempts every five minutes per client IP.
var resetPasswordLimits = []rateLimit{
	{5 * time.Minute, 50},
}

// Key reservation limits per client IP, for reserveSigningKey and
// reserveKemKey, which take no session. A migration reserves once or twice;
// these leave room for a migration service working from one address while
// keeping one client from holding much of a reservation pool.
var keyReservationLimits = []rateLimit{
	{time.Hour, 60},
	{24 * time.Hour, 300},
}

// unauthLimiters holds one limitPool per limit family, so no family's keys
// can sweep, evict or crowd out another's, and mailbox keys never compete
// with client IPs for room.
type unauthLimiters struct {
	resetIP        limitPool
	resetMailbox   limitPool
	resetAccount   limitPool
	resetAttempt   limitPool
	reserveSigning limitPool
	reserveKem     limitPool
}

// maxEmailBytes is the longest address a mailbox can have (RFC 5321's path
// limit, less the angle brackets). Longer ones are refused before any limit
// is consulted, so they never become limiter keys.
const maxEmailBytes = 254

// limitKey is the rate limit key for a client IP: IPv6 addresses are
// grouped by /64, as for the OAuth and deleteAccount limits (see
// clientAddressKey).
func limitKey(ip string) string {
	return clientAddressKey(ip)
}

// limitNow is the time limits are counted at, and reset codes issued at, so
// tests can move both on one clock by setting limitClock.
func (s *Server) limitNow() time.Time {
	if s.limitClock != nil {
		return s.limitClock()
	}
	return time.Now()
}

// allowPasswordResetFrom records one reset request from the request's client
// IP and reports whether it is within passwordResetLimits.
func (s *Server) allowPasswordResetFrom(e echo.Context) bool {
	return s.unauthLimits.resetIP.allow(passwordResetLimits, limitKey(e.RealIP()), s.limitNow())
}

// allowResetMail records one reset mail to email and reports whether the
// mailbox is within resetMailboxLimits. Call it only for requests that are
// otherwise allowed, so refused requests don't use up a mailbox's budget.
func (s *Server) allowResetMail(email string) bool {
	return s.unauthLimits.resetMailbox.allow(resetMailboxLimits, normalizeEmail(email), s.limitNow())
}

// allowResetForAccount records one reset request by a signed-in account and
// reports whether it is within passwordResetLimits. It is keyed by the
// account, not the mailbox, so requests naming the mailbox can't use it up.
func (s *Server) allowResetForAccount(did string) bool {
	return s.unauthLimits.resetAccount.allow(passwordResetLimits, did, s.limitNow())
}

// allowResetPasswordAttempt records one resetPassword attempt from the
// request's client IP and reports whether it is within resetPasswordLimits.
func (s *Server) allowResetPasswordAttempt(e echo.Context) bool {
	return s.unauthLimits.resetAttempt.allow(resetPasswordLimits, limitKey(e.RealIP()), s.limitNow())
}

// allowKeyReservation records one reservation of kind ("signing" or "kem")
// from the request's client IP and reports whether it is within
// keyReservationLimits.
func (s *Server) allowKeyReservation(e echo.Context, kind string) bool {
	pool := &s.unauthLimits.reserveSigning
	if kind == "kem" {
		pool = &s.unauthLimits.reserveKem
	}
	return pool.allow(keyReservationLimits, limitKey(e.RealIP()), s.limitNow())
}

// mailboxLogID identifies a mailbox in logs without writing the address.
func mailboxLogID(email string) string {
	sum := sha256.Sum256([]byte(normalizeEmail(email)))
	return hex.EncodeToString(sum[:8])
}

// resetMailQueueSize bounds the reset mail waiting to go out. A request that
// finds the queue full sends nothing; its code stays valid, as does any
// earlier mail's, since an unexpired code is reused.
const resetMailQueueSize = 64

// mailQueue sends mail from one goroutine, started on first use, holding at
// most one message per mailbox. The zero value is ready to use.
type mailQueue struct {
	once    sync.Once
	jobs    chan mailJob
	mu      sync.Mutex
	pending map[string]bool
}

type mailJob struct {
	mailbox string
	send    func()
}

// enqueue queues send for mailbox and reports whether it did. It never
// blocks, and refuses when the queue is full or already holds mail for the
// mailbox, which would carry the same code.
func (q *mailQueue) enqueue(mailbox string, send func()) bool {
	q.once.Do(func() {
		q.jobs = make(chan mailJob, resetMailQueueSize)
		q.pending = map[string]bool{}
		go q.run()
	})
	mailbox = normalizeEmail(mailbox)
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.pending[mailbox] {
		return false
	}
	select {
	case q.jobs <- mailJob{mailbox, send}:
		q.pending[mailbox] = true
		return true
	default:
		return false
	}
}

func (q *mailQueue) run() {
	for job := range q.jobs {
		q.mu.Lock()
		delete(q.pending, job.mailbox)
		q.mu.Unlock()
		runMailJob(job.send)
	}
}

// runMailJob runs send, so that a panic loses one message rather than the
// queue's only sender.
func runMailJob(send func()) {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("panic sending password reset mail", "panic", r)
		}
	}()
	send()
}
