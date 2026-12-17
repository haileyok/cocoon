package server

import (
	"net/http"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
)

type ComAtprotoSyncGetRepoStatusResponse struct {
	Did    string  `json:"did"`
	Active bool    `json:"active"`
	Status *string `json:"status,omitempty"`
	Rev    *string `json:"rev,omitempty"`
}

// handleSyncGetRepoStatus says whether a repo can be read, so it answers for
// those that can't be.
func (s *Server) handleSyncGetRepoStatus(e echo.Context) error {
	params, err := xrpc.GetParams(e, "com.atproto.sync.getRepoStatus")
	if err != nil {
		return xrpc.Write(e, err)
	}
	repo, err := s.hostedRepo(e.Request().Context(), params.String("did"))
	if err != nil {
		return xrpc.Write(e, err)
	}

	status := repo.Status()
	// As in the reference (sync/getRepoStatus.ts), rev is reported only for
	// an active repo: an inactive one serves no repo to be at a rev of. Nor
	// does an account without a commit.
	var rev *string
	if status == nil && repo.Rev != "" {
		rev = &repo.Rev
	}

	return e.JSON(http.StatusOK, ComAtprotoSyncGetRepoStatusResponse{
		Did:    repo.Did,
		Active: status == nil,
		Status: status,
		Rev:    rev,
	})
}
