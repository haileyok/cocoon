package server

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/emailaddr"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

var (
	errEmailUnsupported = xrpc.ErrInvalidRequest("This email address is not supported, please use a different email.")
	errEmailInUse       = xrpc.ErrInvalidRequest("This email address is already in use, please use a different email.")
	errTokenRequired    = xrpc.NewError(http.StatusBadRequest, "TokenRequired", "confirmation token required")
)

// supportedEmail reports whether an account can have an address. The reference
// bounds only the part before the @; no mailbox has an address longer than
// maxEmailBytes.
func supportedEmail(email string) bool {
	return len(email) <= maxEmailBytes && emailaddr.Valid(email) && !emailaddr.Disposable(email)
}

type ComAtprotoServerUpdateEmailRequest struct {
	Email           string `json:"email"`
	EmailAuthFactor *bool  `json:"emailAuthFactor"`
	Token           string `json:"token"`
}

func (s *Server) handleServerUpdateEmail(e echo.Context) error {
	var req ComAtprotoServerUpdateEmailRequest
	if err := xrpc.Bind(e, "com.atproto.server.updateEmail", &req); err != nil {
		return xrpc.Write(e, err)
	}
	if err := s.updateEmail(e.Request().Context(), e.Get("repo").(*models.RepoActor), &req); err != nil {
		return xrpc.Write(e, err)
	}
	return e.NoContent(http.StatusOK)
}

// updateEmail changes an account's address, or turns codes mailed at sign-in
// on or off when the address is the account's own.
func (s *Server) updateEmail(ctx context.Context, acct *models.RepoActor, req *ComAtprotoServerUpdateEmailRequest) error {
	email := normalizeEmail(req.Email)
	if isAgentEmail(email) {
		return xrpc.ErrInvalidRequest("this email domain is reserved")
	}
	emailFactor := acct.TwoFactorType == models.TwoFactorTypeEmail
	// Account creation can preserve mixed case. Compare normalized addresses
	// for toggles, but retain the stored spelling for the SQL snapshot guard.
	explicitToggle := req.EmailAuthFactor != nil && email == strings.ToLower(acct.Email)
	updates := map[string]any{"two_factor_type": acct.TwoFactorType}
	checkToken := false
	checkAvailable := false

	if req.EmailAuthFactor != nil && *req.EmailAuthFactor {
		// Enabling is only safe for the existing, confirmed mailbox. Never
		// carry an email factor onto an unconfirmed replacement address, or
		// replace an unrelated factor stored in this field.
		if !explicitToggle || acct.EmailConfirmedAt == nil {
			return xrpc.ErrInvalidRequest("Please change and verify your email before enabling OTP")
		}
		if acct.TwoFactorType != models.TwoFactorTypeNone && !emailFactor {
			return xrpc.ErrInvalidRequest("Another second factor is already enabled")
		}
		updates["two_factor_type"] = models.TwoFactorTypeEmail
	} else if explicitToggle {
		// Explicit false is not an email update: preserve confirmation and
		// unrelated challenges. An already-disabled email factor is a no-op.
		if emailFactor {
			if req.Token == "" {
				// The apps ask for the code this way.
				if err := s.mailEmailUpdateCode(ctx, acct); err != nil {
					return err
				}
				return errTokenRequired
			}
			checkToken = true
			updates["two_factor_type"] = models.TwoFactorTypeNone
			updates["email_update_code"] = nil
			updates["email_update_code_expires_at"] = nil
		}
	} else {
		// As the reference does before changing the address: reject what is
		// not an address, then (after the token check below) one already
		// held by another account, rather than leaving that to the unique
		// index, whose violation surfaced as a 500.
		if !supportedEmail(email) {
			return errEmailUnsupported
		}
		if req.Token == "" && acct.EmailConfirmedAt != nil {
			return errTokenRequired
		}
		checkAvailable = true
		// An omitted toggle takes the normal update path, even for the same
		// address. Reset confirmation, the email factor, and every challenge
		// delivered to the old mailbox in the same write. Authenticator
		// credentials, backup codes and shared lockout state are untouched.
		checkToken = req.Token != ""
		maps.Copy(updates, newEmailUpdates(email))
		if emailFactor {
			updates["two_factor_type"] = models.TwoFactorTypeNone
		}
	}

	// The middleware's account snapshot may already be stale. Condition the
	// mutation on every state value used to authorize it; when proof is used,
	// its check and consumption are part of this same atomic SQL statement.
	query := s.db.Client().WithContext(ctx).Model(&models.Repo{}).Where(map[string]any{
		"did":                acct.Repo.Did,
		"email":              acct.Email,
		"email_confirmed_at": acct.EmailConfirmedAt,
		"two_factor_type":    acct.TwoFactorType,
	})
	stale := errAccountChanged
	if checkToken {
		if err := checkEmailCode(acct.EmailUpdateCode, acct.EmailUpdateCodeExpiresAt, req.Token); err != nil {
			return err
		}
		query = query.Where("email_update_code = ? AND email_update_code_expires_at = ? AND email_update_code_expires_at > ?",
			acct.EmailUpdateCode, acct.EmailUpdateCodeExpiresAt, time.Now().UTC())
		stale = errCodeInvalid
	}

	if checkAvailable {
		other, err := s.getRepoByEmail(ctx, email)
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return fmt.Errorf("looking up the address: %w", err)
		}
		if err == nil && other.Did != acct.Repo.Did {
			return errEmailInUse
		}
	}

	result := query.Updates(updates)
	if checkAvailable && isUniqueViolation(result.Error) {
		// Taken by a concurrent update since the check above.
		return errEmailInUse
	}
	if result.Error != nil {
		return fmt.Errorf("storing the address: %w", result.Error)
	}
	if result.RowsAffected != 1 {
		return stale
	}
	return nil
}

// newEmailUpdates is what a new address changes in the account's row, besides
// turning off the codes mailed at sign-in: it is unconfirmed, and no code
// mailed to the old one works any more.
func newEmailUpdates(email string) map[string]any {
	updates := map[string]any{"email": email, "email_confirmed_at": nil}
	for _, kind := range []string{"email_update", "email_verification", "password_reset", "plc_operation", "account_delete", "two_factor"} {
		updates[kind+"_code"] = nil
		updates[kind+"_code_expires_at"] = nil
	}
	return updates
}
