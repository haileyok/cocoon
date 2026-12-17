package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

type ComAtprotoServerRequestPasswordResetRequest struct {
	Email string `json:"email"`
}

// handleServerRequestPasswordReset sends a password reset code. Asked by
// email, without a session, it gives the same answer whether or not an
// account has that address, as the reference PDS does. It sends the mail
// after answering, so SMTP doesn't slow the answer for a real account; the
// database write for one still can, so timing is not entirely uniform.
//
// Requests are limited per client IP, with 429. A mailbox is sent at most
// one mail every two minutes: within that a request still gets 200 but sends
// nothing, and the code sent at most two minutes earlier is still valid for
// thirteen more. So requests naming someone's address can neither lock them out
// with 429 nor leave them without a usable code.
func (s *Server) handleServerRequestPasswordReset(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleServerRequestPasswordReset")

	urepo, signedIn := e.Get("repo").(*models.RepoActor)
	if !signedIn {
		var req ComAtprotoServerRequestPasswordResetRequest
		if err := xrpc.Bind(e, "com.atproto.server.requestPasswordReset", &req); err != nil {
			return xrpc.Write(e, err)
		}
		// No account can have either. Before any limit, so an address never
		// becomes a limiter key longer than a mailbox can be.
		if req.Email == "" || len(req.Email) > maxEmailBytes {
			return xrpc.Write(e, errNoEmailAddress)
		}

		// The IP first: a refused request must not count against the
		// mailbox. Both come before the lookup, so the answer doesn't
		// depend on whether an account has the address.
		if !s.allowPasswordResetFrom(e) {
			return rateLimitExceeded(e)
		}
		if !s.allowResetMail(req.Email) {
			logger.Info("password reset mail not sent: mailbox over its limit", "mailbox", mailboxLogID(req.Email))
			return e.NoContent(http.StatusOK)
		}

		murepo, err := s.getRepoActorByEmail(ctx, req.Email)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return e.NoContent(http.StatusOK)
		}
		if err != nil {
			return xrpc.InternalError(e, fmt.Errorf("looking up the account: %w", err))
		}

		urepo = murepo
	} else if !s.allowPasswordResetFrom(e) || !s.allowResetForAccount(urepo.Repo.Did) {
		return rateLimitExceeded(e)
	} else if urepo.Email == "" || isAgentEmail(urepo.Email) {
		return xrpc.Write(e, errNoEmailAddress)
	}

	code, err := s.issuePasswordResetCode(ctx, urepo)
	if errors.Is(err, errPasswordResetStale) {
		if !signedIn {
			return e.NoContent(http.StatusOK)
		}
		return xrpc.Write(e, errAccountChanged)
	}
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("storing the code: %w", err))
	}

	send := s.sendResetMail
	if send == nil {
		send = s.sendPasswordReset
	}

	if !signedIn {
		email, handle := urepo.Email, urepo.Handle
		if !s.resetMail.enqueue(email, func() {
			if err := send(email, handle, code); err != nil {
				logger.Error("error sending email", "error", err)
			}
		}) {
			logger.Info("password reset mail not queued: the queue is full or already holds mail for this mailbox", "mailbox", mailboxLogID(email))
		}
		return e.NoContent(http.StatusOK)
	}

	if err := send(urepo.Email, urepo.Handle, code); err != nil {
		return xrpc.InternalError(e, fmt.Errorf("mailing the code: %w", err))
	}

	return e.NoContent(http.StatusOK)
}

// errPasswordResetStale means the account no longer has the address it was
// read with.
var errPasswordResetStale = errors.New("account email changed")

// maxResetCodeLifetime is how long a reset code may be kept and re-sent
// before a request replaces it.
const maxResetCodeLifetime = time.Hour

// issuePasswordResetCode gives the account a reset code valid for another
// emailCodeLifetime and returns it. An unexpired code issued within
// maxResetCodeLifetime is kept rather than replaced, so asking again doesn't
// make the code in an earlier mail useless; an older one is replaced, so
// repeated requests can't keep one code alive indefinitely.
func (s *Server) issuePasswordResetCode(ctx context.Context, urepo *models.RepoActor) (string, error) {
	now := s.limitNow().UTC()
	fresh := newEmailCode()
	var code string
	err := s.db.Transaction(ctx, func(tx *db.DB) error {
		// Do not recreate a cleared recovery challenge for an old mailbox if
		// updateEmail completed after this request read the account.
		const keep = `password_reset_code IS NOT NULL AND password_reset_code_expires_at > ?
			AND password_reset_code_issued_at IS NOT NULL AND password_reset_code_issued_at > ?`
		issuedAfter := now.Add(-maxResetCodeLifetime)
		result := tx.Exec(ctx, `UPDATE repos SET
			password_reset_code = CASE WHEN `+keep+` THEN password_reset_code ELSE ? END,
			password_reset_code_issued_at = CASE WHEN `+keep+` THEN password_reset_code_issued_at ELSE ? END,
			password_reset_code_expires_at = ?
			WHERE did = ? AND email = ?`, nil, now, issuedAfter, fresh, now, issuedAfter, now, now.Add(emailCodeLifetime), urepo.Repo.Did, urepo.Email)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return errPasswordResetStale
		}
		return tx.Raw(ctx, "SELECT password_reset_code FROM repos WHERE did = ?", nil, urepo.Repo.Did).Scan(&code).Error
	})
	if err != nil {
		return "", err
	}
	if code == "" {
		return "", errors.New("password reset code missing after update")
	}
	return code, nil
}
