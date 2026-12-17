package server

import (
	"context"
	"net/http"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

type ComAtprotoRequestEmailUpdateResponse struct {
	TokenRequired bool `json:"tokenRequired"`
}

func (s *Server) handleServerRequestEmailUpdate(e echo.Context) error {
	acct := e.Get("repo").(*models.RepoActor)
	if acct.Email == "" || isAgentEmail(acct.Email) {
		return xrpc.Write(e, errNoEmailAddress)
	}
	tokenRequired := acct.EmailConfirmedAt != nil
	if tokenRequired {
		if err := s.mailEmailUpdateCode(e.Request().Context(), acct); err != nil {
			return xrpc.Write(e, err)
		}
	}
	return e.JSON(http.StatusOK, ComAtprotoRequestEmailUpdateResponse{TokenRequired: tokenRequired})
}

// mailEmailUpdateCode mails the code that updateEmail wants for an account
// whose address is confirmed.
func (s *Server) mailEmailUpdateCode(ctx context.Context, acct *models.RepoActor) error {
	// Only issue for the mailbox and state that will receive the email. A
	// concurrent change or proof consumption invalidates this snapshot.
	return s.mailEmailCode(ctx, acct, "email_update", map[string]any{
		"email_confirmed_at":           acct.EmailConfirmedAt,
		"email_update_code":            acct.EmailUpdateCode,
		"email_update_code_expires_at": acct.EmailUpdateCodeExpiresAt,
	}, s.sendEmailUpdate)
}
