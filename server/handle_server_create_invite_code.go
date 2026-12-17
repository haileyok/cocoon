package server

import (
	"net/http"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
)

type ComAtprotoServerCreateInviteCodeRequest struct {
	UseCount   int     `json:"useCount"`
	ForAccount *string `json:"forAccount,omitempty"`
}

type ComAtprotoServerCreateInviteCodeResponse struct {
	Code string `json:"code"`
}

func (s *Server) handleCreateInviteCode(e echo.Context) error {
	var req ComAtprotoServerCreateInviteCodeRequest
	if err := xrpc.Bind(e, "com.atproto.server.createInviteCode", &req); err != nil {
		return xrpc.Write(e, err)
	}
	if req.UseCount < 1 {
		return xrpc.InvalidRequest(e, "useCount must be at least 1")
	}
	account := adminInviteOwner
	if req.ForAccount != nil {
		account = *req.ForAccount
	}
	made, err := s.storeInviteCodes(e.Request().Context(), []string{account}, 1, req.UseCount)
	if err != nil {
		return xrpc.InternalError(e, err)
	}
	return e.JSON(http.StatusOK, ComAtprotoServerCreateInviteCodeResponse{Code: made[0].Codes[0]})
}
