package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

type ComAtprotoServerConfirmEmailRequest struct {
	Email string `json:"email"`
	Token string `json:"token"`
}

func (s *Server) handleServerConfirmEmail(e echo.Context) error {
	var req ComAtprotoServerConfirmEmailRequest
	if err := xrpc.Bind(e, "com.atproto.server.confirmEmail", &req); err != nil {
		return xrpc.Write(e, err)
	}
	if err := s.confirmEmail(e.Request().Context(), e.Get("repo").(*models.RepoActor), &req); err != nil {
		return xrpc.Write(e, err)
	}
	return e.NoContent(http.StatusOK)
}

// confirmEmail confirms an account's address with the code mailed to it.
func (s *Server) confirmEmail(ctx context.Context, acct *models.RepoActor, req *ComAtprotoServerConfirmEmailRequest) error {
	if !strings.EqualFold(req.Email, acct.Email) {
		return xrpc.NewError(http.StatusBadRequest, "InvalidEmail", "invalid email")
	}
	if err := checkEmailCode(acct.EmailVerificationCode, acct.EmailVerificationCodeExpiresAt, req.Token); err != nil {
		return err
	}

	// Bind proof consumption to the exact stored mailbox and challenge, not
	// merely the middleware snapshot. Concurrent uses can have only one winner.
	now := time.Now().UTC()
	result := s.db.Client().WithContext(ctx).Model(&models.Repo{}).
		Where("did = ? AND email = ? AND email_verification_code = ? AND email_verification_code_expires_at = ? AND email_verification_code_expires_at > ?",
			acct.Repo.Did, acct.Email, acct.EmailVerificationCode, acct.EmailVerificationCodeExpiresAt, now).
		Updates(map[string]any{
			"email_verification_code":            nil,
			"email_verification_code_expires_at": nil,
			"email_confirmed_at":                 now,
		})
	if result.Error != nil {
		return fmt.Errorf("storing the confirmation: %w", result.Error)
	}
	if result.RowsAffected != 1 {
		return errCodeInvalid
	}
	return nil
}
