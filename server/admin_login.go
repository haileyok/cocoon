package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"sync"
	"time"

	"github.com/labstack/echo/v4"
)

// adminGuessLimits are how many wrong admin passwords a client address may
// send, an IPv6 one counted as limitPool.countClient does. The numbers are
// those of an account's sign-in (loginLimits). The reference has no such limit.
var adminGuessLimits = []rateLimit{{5 * time.Minute, 30}, {24 * time.Hour, 300}}

// adminGuesses counts wrong admin passwords. Right ones are not counted.
type adminGuesses struct {
	// mu is held from looking at the count until a wrong password is in it.
	// Otherwise guesses sent all at once would all be compared, and the one
	// that is right would tell.
	mu   sync.Mutex
	pool limitPool
}

// adminLogin is what a request's basic auth credentials amount to.
type adminLogin int

const (
	adminAbsent   adminLogin = iota // none that can be read
	adminRefused                    // not the admin's
	adminBlocked                    // not looked at: too many wrong ones from this address
	adminAccepted                   // the admin's
)

// adminLoginKey is the echo context key of the request's adminLogin.
const adminLoginKey = "adminLogin"

// adminLogin checks whether the request carries the admin's name and password.
// Nothing else may read them, so that every wrong password counts against the
// client's address whatever method it was sent to, and an address over the
// limit learns nothing from any. Asking again gives the same answer without
// counting again.
//
// If the answer is adminBlocked, the rate limit headers are set and the
// request has to be answered with errRateLimited. requireAdmin does that.
func (s *Server) adminLogin(e echo.Context) adminLogin {
	if login, ok := e.Get(adminLoginKey).(adminLogin); ok {
		return login
	}
	login := s.checkAdminLogin(e)
	e.Set(adminLoginKey, login)
	return login
}

func (s *Server) checkAdminLogin(e echo.Context) adminLogin {
	name, password, ok := e.Request().BasicAuth()
	if !ok {
		return adminAbsent
	}
	if password == "" || s.config.AdminPassword == "" {
		return adminRefused // there is nothing to guess with, or to guess
	}
	// Digests, so that the password's length doesn't show in the time either.
	got, want := sha256.Sum256([]byte(password)), sha256.Sum256([]byte(s.config.AdminPassword))
	rule := limitRule{limits: adminGuessLimits}
	now := s.limitNow()

	s.adminGuesses.mu.Lock()
	defer s.adminGuesses.mu.Unlock()
	if st := s.adminGuesses.pool.peekClient(rule, "", e.RealIP(), now); !st.ok {
		withinLimit(e, st, now)
		return adminBlocked
	}
	if subtle.ConstantTimeCompare(got[:], want[:]) == 1 && name == "admin" {
		return adminAccepted
	}
	s.adminGuesses.pool.countClient(rule, "", e.RealIP(), now)
	return adminRefused
}

// requireAdmin returns the error to answer with, or nil for the admin.
func (s *Server) requireAdmin(e echo.Context) error {
	switch s.adminLogin(e) {
	case adminAccepted:
		return nil
	case adminBlocked:
		return errRateLimited()
	}
	return errAuthRequired("AuthenticationRequired", "Authentication Required")
}
