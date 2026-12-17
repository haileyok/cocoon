package server

import (
	"fmt"

	"github.com/google/uuid"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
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
	ctx := e.Request().Context()

	var req ComAtprotoServerCreateInviteCodeRequest
	if err := xrpc.Bind(e, "com.atproto.server.createInviteCode", &req); err != nil {
		return xrpc.Write(e, err)
	}

	if req.UseCount < 1 {
		return xrpc.InvalidRequest(e, "useCount must be at least 1")
	}

	ic := uuid.NewString()

	var acc string
	if req.ForAccount == nil {
		acc = "admin"
	} else {
		acc = *req.ForAccount
	}

	if err := s.db.Create(ctx, &models.InviteCode{
		Code:              ic,
		Did:               acc,
		RemainingUseCount: req.UseCount,
	}, nil).Error; err != nil {
		return xrpc.InternalError(e, fmt.Errorf("creating invite code: %w", err))
	}

	return e.JSON(200, ComAtprotoServerCreateInviteCodeResponse{
		Code: ic,
	})
}
