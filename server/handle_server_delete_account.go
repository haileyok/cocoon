package server

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/haileyok/cocoon/internal/password"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

type ComAtprotoServerDeleteAccountRequest struct {
	Did      string `json:"did"`
	Password string `json:"password"`
	Token    string `json:"token"`
}

// The reference's refusals (deleteAccount.ts).
var (
	errNoSuchAccount    = xrpc.ErrInvalidRequest("account not found")
	errBadDidOrPassword = xrpc.NewError(http.StatusUnauthorized, "", "Invalid did or password")
	errAccountTakedown  = xrpc.NewError(http.StatusUnauthorized, "AccountTakedown", "Account has been taken down")
)

func (s *Server) handleServerDeleteAccount(e echo.Context) error {
	// Unauthenticated and password-checking, so limited per client IP as in
	// the reference PDS.
	if !s.allowDeleteAccount(e) {
		return rateLimitExceeded(e)
	}
	var req ComAtprotoServerDeleteAccountRequest
	if err := xrpc.Bind(e, "com.atproto.server.deleteAccount", &req); err != nil {
		return xrpc.Write(e, err)
	}
	if password.Length(req.Password) > password.MaxLength {
		return xrpc.Fail(e, http.StatusUnauthorized, "", "Password too long. Consider resetting your password.")
	}
	// No account has a longer DID, so don't count one against the limits
	// (or look it up).
	if len(req.Did) > maxLoginIdentifierBytes {
		return xrpc.Write(e, errNoSuchAccount)
	}
	// This checks the account's password, so it shares createSession's
	// per-identifier limit: guessing here must not get around it.
	if !s.loginLimits.allow(e, req.Did, s.limitNow()) {
		return rateLimitExceeded(e)
	}
	if err := s.deleteOwnAccount(e.Request().Context(), &req); err != nil {
		return xrpc.Write(e, err)
	}
	return e.NoContent(http.StatusOK)
}

// deleteOwnAccount deletes an account for someone with its password and the
// code mailed to it.
func (s *Server) deleteOwnAccount(ctx context.Context, req *ComAtprotoServerDeleteAccountRequest) error {
	// Verify the password and token before taking the repository lock, so a
	// guess (and its bcrypt) never holds up the account's own writes.
	acct, err := s.getRepoActorByDid(ctx, req.Did)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return errNoSuchAccount
	}
	if err != nil {
		return fmt.Errorf("looking up the account: %w", err)
	}
	if !password.Matches(acct.Repo.Password, req.Password) {
		return errBadDidOrPassword
	}
	// Any of this may have changed by the time the account is deleted. It is
	// checked again then, without another bcrypt.
	allowed := func(now *models.Repo) error {
		if now.Password != acct.Repo.Password {
			return errBadDidOrPassword
		}
		if err := checkAccountDeleteToken(now, req.Token); err != nil {
			return err
		}
		// As in the reference PDS, a taken-down account can't be deleted by
		// its owner.
		if now.TakenDown() {
			return errAccountTakedown
		}
		return nil
	}
	if err := allowed(&acct.Repo); err != nil {
		return err
	}
	return s.deleteAccount(ctx, req.Did, allowed)
}

// checkAccountDeleteToken reports the reference PDS's error if token is not
// the account's current, unexpired deletion code.
func checkAccountDeleteToken(repo *models.Repo, token string) error {
	if repo.AccountDeleteCode == nil || repo.AccountDeleteCodeExpiresAt == nil ||
		subtle.ConstantTimeCompare([]byte(*repo.AccountDeleteCode), []byte(token)) != 1 {
		return xrpc.ErrInvalidToken("Token is invalid")
	}
	if time.Now().UTC().After(*repo.AccountDeleteCodeExpiresAt) {
		return xrpc.NewError(http.StatusBadRequest, "ExpiredToken", "Token is expired")
	}
	return nil
}
