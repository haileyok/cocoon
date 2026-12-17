package server

import (
	"errors"
	"fmt"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

func (s *Server) handleServerDeactivateAccount(e echo.Context) error {
	// deleteAfter is only checked. The reference stores it, and then does
	// nothing with it.
	var req struct {
		DeleteAfter string `json:"deleteAfter"`
	}
	if err := xrpc.Bind(e, "com.atproto.server.deactivateAccount", &req); err != nil {
		return xrpc.Write(e, err)
	}

	did := e.Get("repo").(*models.RepoActor).Repo.Did
	unlock := s.lockRepoWrite(did)
	defer unlock()

	// A taken-down account may deactivate too; the event reports the stored
	// status, which keeps the takedown.
	err := s.storeDeactivated(e.Request().Context(), did, true)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return repoGoneError(e) // deleted since the request was authenticated
	}
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("deactivating the account: %w", err))
	}
	return e.NoContent(200)
}
