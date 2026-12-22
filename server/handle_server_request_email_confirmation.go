package server

import (
	"net/http"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

// handleServerRequestEmailConfirmation mails a code to confirm the account's
// address. As in the reference, an address that is confirmed already gets one
// too.
func (s *Server) handleServerRequestEmailConfirmation(e echo.Context) error {
	acct := e.Get("repo").(*models.RepoActor)
	// Only replace the challenge if the confirmation and the prior challenge
	// still match.
	if err := s.mailEmailCode(e.Request().Context(), acct, "email_verification", map[string]any{
		"email_confirmed_at":                 acct.EmailConfirmedAt,
		"email_verification_code":            acct.EmailVerificationCode,
		"email_verification_code_expires_at": acct.EmailVerificationCodeExpiresAt,
	}, s.sendEmailVerification); err != nil {
		return xrpc.Write(e, err)
	}
	return e.NoContent(http.StatusOK)
}
