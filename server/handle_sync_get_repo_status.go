package server

import (
	"errors"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

type ComAtprotoSyncGetRepoStatusResponse struct {
	Did    string  `json:"did"`
	Active bool    `json:"active"`
	Status *string `json:"status,omitempty"`
	Rev    *string `json:"rev,omitempty"`
}

// TODO: make this actually do the right thing
func (s *Server) handleSyncGetRepoStatus(e echo.Context) error {
	ctx := e.Request().Context()

	did := e.QueryParam("did")
	if did == "" {
		return helpers.InputError(e, nil)
	}

	urepo, err := s.getRepoActorByDid(ctx, did)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return helpers.InputError(e, to.StringPtr("RepoNotFound"))
	}
	if err != nil {
		s.logger.Error("error looking up repo", "endpoint", "com.atproto.sync.getRepoStatus", "error", err)
		return helpers.ServerError(e, nil)
	}

	// As in the reference (sync/getRepoStatus.ts), rev is reported only for
	// an active repo: an inactive one serves no repo to be at a rev of.
	var rev *string
	if urepo.Active() {
		rev = &urepo.Rev
	}

	return e.JSON(200, ComAtprotoSyncGetRepoStatusResponse{
		Did:    urepo.Repo.Did,
		Active: urepo.Active(),
		Status: urepo.Status(),
		Rev:    rev,
	})
}
