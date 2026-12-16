package server

import (
	"strings"
	"sync"
	"time"

	"github.com/labstack/echo/v4"
)

// Password reset limits, as in the reference PDS's requestPasswordReset: 15
// an hour and 50 a day. They apply per client IP and, separately, per mailbox,
// so neither one client nor many can flood one inbox.
var passwordResetLimits = [2]rateLimit{
	{time.Hour, 15},
	{24 * time.Hour, 50},
}

// Key reservation limits per client IP, for reserveSigningKey and
// reserveKemKey, which take no session. A migration reserves once or twice;
// these leave room for a migration service working from one address while
// keeping one client from holding much of a reservation pool.
var keyReservationLimits = [2]rateLimit{
	{time.Hour, 60},
	{24 * time.Hour, 300},
}

// allowPasswordReset records one reset request for email from the request's
// client IP and reports whether both are within passwordResetLimits. It
// depends only on the inputs, never on whether an account has the address.
func (s *Server) allowPasswordReset(e echo.Context, email string) bool {
	now := time.Now()
	byIP := s.unauthLimits.allow(passwordResetLimits, "reset-ip:"+e.RealIP(), now)
	byMailbox := s.unauthLimits.allow(passwordResetLimits, "reset-email:"+strings.ToLower(strings.TrimSpace(email)), now)
	return byIP && byMailbox
}

// allowKeyReservation records one reservation of kind ("signing" or "kem")
// from the request's client IP and reports whether it is within
// keyReservationLimits.
func (s *Server) allowKeyReservation(e echo.Context, kind string) bool {
	return s.unauthLimits.allow(keyReservationLimits, "reserve-"+kind+"-ip:"+e.RealIP(), time.Now())
}

// resetMailQueueSize bounds the reset mail waiting to go out. A request that
// finds the queue full sends nothing; its code stays valid, as does any
// earlier mail's, since an unexpired code is reused.
const resetMailQueueSize = 64

// mailQueue sends mail from one goroutine, started on first use. The zero
// value is ready to use.
type mailQueue struct {
	once sync.Once
	jobs chan func()
}

// enqueue queues job and reports whether there was room for it. It never
// blocks.
func (q *mailQueue) enqueue(job func()) bool {
	q.once.Do(func() {
		q.jobs = make(chan func(), resetMailQueueSize)
		go func() {
			for job := range q.jobs {
				job()
			}
		}()
	})
	select {
	case q.jobs <- job:
		return true
	default:
		return false
	}
}
