package server

import (
	"errors"
	"fmt"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

type ComAtprotoSyncGetLatestCommitResponse struct {
	Cid string `json:"cid"`
	Rev string `json:"rev"`
}

func (s *Server) handleSyncGetLatestCommit(e echo.Context) error {
	ctx := e.Request().Context()

	params, err := xrpc.GetParams(e, "com.atproto.sync.getLatestCommit")
	if err != nil {
		return xrpc.Write(e, err)
	}
	did := params.String("did")

	urepo, err := s.getRepoActorByDid(ctx, did)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return xrpc.Fail(e, 400, "RepoNotFound", "Could not find repo for DID: "+did)
	}
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("looking up repo: %w", err))
	}

	c, err := repoRootCID(urepo.Root)
	if err != nil {
		return err
	}

	return e.JSON(200, ComAtprotoSyncGetLatestCommitResponse{
		Cid: c.String(),
		Rev: urepo.Rev,
	})
}
