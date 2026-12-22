package server

import (
	"errors"
	"net/http"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
)

type ComAtprotoSyncGetLatestCommitResponse struct {
	Cid string `json:"cid"`
	Rev string `json:"rev"`
}

func (s *Server) handleSyncGetLatestCommit(e echo.Context) error {
	params, err := xrpc.GetParams(e, "com.atproto.sync.getLatestCommit")
	if err != nil {
		return xrpc.Write(e, err)
	}
	did := params.String("did")

	repo, err := s.repoForRead(e, did)
	if err != nil {
		return xrpc.Write(e, err)
	}
	head, err := repo.head()
	if errors.Is(err, errNoRepoRoot) {
		return xrpc.Fail(e, http.StatusBadRequest, "RepoNotFound", "Could not find root for DID: "+did)
	}
	if err != nil {
		return xrpc.InternalError(e, err)
	}

	return e.JSON(http.StatusOK, ComAtprotoSyncGetLatestCommitResponse{
		Cid: head.String(),
		Rev: repo.Rev,
	})
}
