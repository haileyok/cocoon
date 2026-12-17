package server

import (
	"context"
	"crypto/subtle"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
)

// emailCodeLifetime is how long a mailed code is valid, as in the reference.
// The mails say fifteen minutes.
const emailCodeLifetime = 15 * time.Minute

var (
	errCodeInvalid    = xrpc.ErrInvalidToken("Token is invalid")
	errCodeExpired    = xrpc.NewError(http.StatusBadRequest, "ExpiredToken", "Token is expired")
	errNoEmailAddress = xrpc.ErrInvalidRequest("account does not have an email address")

	// errAccountChanged is cocoon's own: another request changed what this one
	// had read, such as the address a code was about to be mailed to.
	errAccountChanged = xrpc.ErrInvalidRequest("The account was changed by another request. Please try again.")
)

// newEmailCode makes up a code to mail, in the one form that the apps let
// people type: XXXXX-XXXXX in upper-case base32 (the reference's
// getRandomToken, which it upper-cases).
func newEmailCode() string {
	return helpers.RandomVarchar(5) + "-" + helpers.RandomVarchar(5)
}

// checkEmailCode returns why a typed code isn't the one that was mailed, if it
// isn't. People may type it in lower case.
func checkEmailCode(mailed *string, expiresAt *time.Time, typed string) error {
	if mailed == nil || expiresAt == nil || subtle.ConstantTimeCompare([]byte(*mailed), []byte(strings.ToUpper(typed))) != 1 {
		return errCodeInvalid
	}
	if !time.Now().Before(*expiresAt) {
		return errCodeExpired
	}
	return nil
}

// mailEmailCode gives the account a new code of a kind ("account_delete", say,
// which names its columns) and mails it with send. unchanged is what must
// still hold of the account, besides its address: a code must not reach an
// address that the account has left.
func (s *Server) mailEmailCode(ctx context.Context, acct *models.RepoActor, kind string, unchanged map[string]any, send func(email, handle, code string) error) error {
	// An agent's address is made up.
	if acct.Email == "" || isAgentEmail(acct.Email) {
		return errNoEmailAddress
	}
	code := newEmailCode()
	result := s.db.Client().WithContext(ctx).Model(&models.Repo{}).
		Where("did = ? AND email = ?", acct.Repo.Did, acct.Email).Where(unchanged).
		Updates(map[string]any{kind + "_code": code, kind + "_code_expires_at": time.Now().Add(emailCodeLifetime).UTC()})
	if result.Error != nil {
		return fmt.Errorf("storing the code: %w", result.Error)
	}
	if result.RowsAffected != 1 {
		return errAccountChanged
	}
	if err := send(acct.Email, acct.Handle, code); err != nil {
		return fmt.Errorf("mailing the code: %w", err)
	}
	return nil
}
