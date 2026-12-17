package server

import (
	"errors"
	"net/http"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
)

// The reference still serves these two methods, which the lexicons call
// deprecated.

type ComAtprotoSyncGetHeadResponse struct {
	Root string `json:"root"`
}

// handleSyncGetHead is getLatestCommit without the rev.
func (s *Server) handleSyncGetHead(e echo.Context) error {
	params, err := xrpc.GetParams(e, "com.atproto.sync.getHead")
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
		return xrpc.Fail(e, http.StatusBadRequest, "HeadNotFound", "Could not find root for DID: "+did)
	}
	if err != nil {
		return xrpc.InternalError(e, err)
	}
	return e.JSON(http.StatusOK, ComAtprotoSyncGetHeadResponse{Root: head.String()})
}

// handleSyncGetCheckout is getRepo without since.
func (s *Server) handleSyncGetCheckout(e echo.Context) error {
	params, err := xrpc.GetParams(e, "com.atproto.sync.getCheckout")
	if err != nil {
		return xrpc.Write(e, err)
	}
	return s.sendRepo(e, params.String("did"), "")
}
