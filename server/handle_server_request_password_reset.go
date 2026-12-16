package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

type ComAtprotoServerRequestPasswordResetRequest struct {
	Email string `json:"email" validate:"required"`
}

// handleServerRequestPasswordReset sends a password reset code. Asked by
// email, without a session, it answers the same way whether or not an account
// has that address, as the reference PDS does, and sends the mail after
// answering, so the time taken doesn't tell either.
func (s *Server) handleServerRequestPasswordReset(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleServerRequestPasswordReset")

	urepo, signedIn := e.Get("repo").(*models.RepoActor)
	if !signedIn {
		var req ComAtprotoServerRequestPasswordResetRequest
		if err := e.Bind(&req); err != nil {
			return err
		}

		if err := e.Validate(req); err != nil {
			return err
		}

		// Limit before the lookup, so the answer doesn't depend on whether
		// an account has the address.
		if !s.allowPasswordReset(e, req.Email) {
			return rateLimitExceeded(e)
		}

		murepo, err := s.getRepoActorByEmail(ctx, req.Email)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return e.NoContent(200)
		}
		if err != nil {
			logger.Error("error looking up account by email", "error", err)
			return helpers.ServerError(e, nil)
		}

		urepo = murepo
	} else if !s.allowPasswordReset(e, urepo.Email) {
		return rateLimitExceeded(e)
	}

	code, err := s.issuePasswordResetCode(ctx, urepo)
	if errors.Is(err, errPasswordResetStale) {
		if !signedIn {
			return e.NoContent(200)
		}
		return helpers.InputError(e, nil)
	}
	if err != nil {
		logger.Error("error updating repo", "error", err)
		return helpers.ServerError(e, nil)
	}

	if !signedIn {
		email, handle := urepo.Email, urepo.Handle
		if !s.resetMail.enqueue(func() {
			if err := s.sendPasswordReset(email, handle, code); err != nil {
				logger.Error("error sending email", "error", err)
			}
		}) {
			logger.Warn("password reset mail queue is full; not sending")
		}
		return e.NoContent(200)
	}

	if err := s.sendPasswordReset(urepo.Email, urepo.Handle, code); err != nil {
		logger.Error("error sending email", "error", err)
		return helpers.ServerError(e, nil)
	}

	return e.NoContent(200)
}

// errPasswordResetStale means the account no longer has the address it was
// read with.
var errPasswordResetStale = errors.New("account email changed")

// issuePasswordResetCode gives the account a reset code valid for ten more
// minutes and returns it. An unexpired code is kept rather than replaced, so
// asking again doesn't make the code in an earlier mail useless.
func (s *Server) issuePasswordResetCode(ctx context.Context, urepo *models.RepoActor) (string, error) {
	now := time.Now().UTC()
	fresh := fmt.Sprintf("%s-%s", helpers.RandomVarchar(5), helpers.RandomVarchar(5))
	var code string
	err := s.db.Transaction(ctx, func(tx *db.DB) error {
		// Do not recreate a cleared recovery challenge for an old mailbox if
		// updateEmail completed after this request read the account.
		result := tx.Exec(ctx, `UPDATE repos SET
			password_reset_code = CASE WHEN password_reset_code IS NOT NULL AND password_reset_code_expires_at > ? THEN password_reset_code ELSE ? END,
			password_reset_code_expires_at = ?
			WHERE did = ? AND email = ?`, nil, now, fresh, now.Add(10*time.Minute), urepo.Repo.Did, urepo.Email)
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
