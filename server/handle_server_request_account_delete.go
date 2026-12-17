package server

import (
	"fmt"
	"net/http"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

func (s *Server) handleServerRequestAccountDelete(e echo.Context) error {
	acct := e.Get("repo").(*models.RepoActor)
	if err := s.mailEmailCode(e.Request().Context(), acct, "account_delete", nil, s.sendAccountDeleteEmail); err != nil {
		return xrpc.Write(e, err)
	}
	return e.NoContent(http.StatusOK)
}

func (s *Server) sendAccountDeleteEmail(email, handle, token string) error {
	if s.mail == nil {
		return nil
	}

	s.mailLk.Lock()
	defer s.mailLk.Unlock()

	s.mail.To(email)
	s.mail.Subject("Account Deletion Request for " + s.config.Hostname)
	s.mail.Plain().Set(fmt.Sprintf("Hello %s. Your account deletion code is %s. This code will expire in fifteen minutes. If you did not request this, please ignore this email.", handle, token))

	if err := s.sendMail(email); err != nil {
		return err
	}

	return nil
}
