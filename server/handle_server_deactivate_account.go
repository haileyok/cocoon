package server

import (
	"time"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

type ComAtprotoServerDeactivateAccountRequest struct {
	// NOTE: this implementation will not pay attention to this value
	DeleteAfter time.Time `json:"deleteAfter"`
}

func (s *Server) handleServerDeactivateAccount(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleServerDeactivateAccount")

	var req ComAtprotoServerDeactivateAccountRequest
	if err := e.Bind(&req); err != nil {
		logger.Error("error binding", "error", err)
		return helpers.ServerError(e, nil)
	}

	urepo := e.Get("repo").(*models.RepoActor)
	unlock := s.lockRepoWrite(urepo.Repo.Did)
	defer unlock()

	if err := s.db.Exec(ctx, "UPDATE repos SET deactivated = ? WHERE did = ?", nil, true, urepo.Repo.Did).Error; err != nil {
		logger.Error("error updating account status to deactivated", "error", err)
		return helpers.ServerError(e, nil)
	}

	// A taken-down account may deactivate too; the event reports the stored
	// status, which keeps the takedown.
	if err := s.emitAccountStatus(ctx, urepo.Repo.Did); err != nil {
		logger.Error("error announcing account status", "error", err)
	}

	return e.NoContent(200)
}
