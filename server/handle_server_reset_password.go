package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/haileyok/cocoon/internal/password"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

var errPasswordLength = xrpc.ErrInvalidRequest("Invalid password length.")

type ComAtprotoServerResetPasswordRequest struct {
	Token    string `json:"token"`
	Password string `json:"password"`
}

func (s *Server) handleServerResetPassword(e echo.Context) error {
	// Codes are guessable only by trying them, so attempts are limited per
	// client IP, as in the reference PDS.
	if !s.allowResetPasswordAttempt(e) {
		return rateLimitExceeded(e)
	}
	var req ComAtprotoServerResetPasswordRequest
	if err := xrpc.Bind(e, "com.atproto.server.resetPassword", &req); err != nil {
		return xrpc.Write(e, err)
	}
	if err := s.resetPassword(e.Request().Context(), clientAddressKey(e.RealIP()), &req); err != nil {
		return xrpc.Write(e, err)
	}
	return e.NoContent(http.StatusOK)
}

// resetPassword sets a new password for the account that a code was mailed to.
func (s *Server) resetPassword(ctx context.Context, client string, req *ComAtprotoServerResetPasswordRequest) error {
	if password.Length(req.Password) > password.MaxNewLength {
		return errPasswordLength
	}
	var repo models.Repo
	err := s.db.Client().WithContext(ctx).Where("password_reset_code = ?", strings.ToUpper(req.Token)).
		Order("password_reset_code_expires_at DESC").Take(&repo).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return errCodeInvalid
	}
	if err != nil {
		return fmt.Errorf("looking up the code: %w", err)
	}
	if err := checkEmailCode(repo.PasswordResetCode, repo.PasswordResetCodeExpiresAt, req.Token); err != nil {
		return err
	}
	// The reference lets an account have an empty password; cocoon doesn't. The
	// code isn't used up.
	if req.Password == "" {
		return errPasswordLength
	}
	hash, err := s.passwords.Hash(ctx, client, req.Password)
	if err != nil {
		return fmt.Errorf("hashing the password: %w", err)
	}
	err = s.db.ResetPassword(ctx, repo.Did, hash, repo.PasswordResetCode)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return errCodeInvalid // used by another request meanwhile
	}
	if err != nil {
		return fmt.Errorf("storing the password: %w", err)
	}
	return nil
}
