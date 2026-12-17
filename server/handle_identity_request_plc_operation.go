package server

import (
	"net/http"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

func (s *Server) handleIdentityRequestPlcOperationSignature(e echo.Context) error {
	acct := e.Get("repo").(*models.RepoActor)
	if err := s.mailEmailCode(e.Request().Context(), acct, "plc_operation", nil, s.sendPlcTokenReset); err != nil {
		return xrpc.Write(e, err)
	}
	return e.NoContent(http.StatusOK)
}
