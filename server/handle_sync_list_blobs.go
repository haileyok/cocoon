package server

import (
	"fmt"
	"net/http"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
)

type ComAtprotoSyncListBlobsResponse struct {
	Cursor *string  `json:"cursor,omitempty"`
	Cids   []string `json:"cids"`
}

func (s *Server) handleSyncListBlobs(e echo.Context) error {
	params, err := xrpc.GetParams(e, "com.atproto.sync.listBlobs")
	if err != nil {
		return xrpc.Write(e, err)
	}
	limit := params.Int("limit")
	repo, err := s.repoForRead(e, params.String("did"))
	if err != nil {
		return xrpc.Write(e, err)
	}

	// Like the reference, list distinct public-record references, not uploads.
	// This excludes temporary/space-only blobs and includes referenced blobs
	// even when their payload has not yet arrived during a repository migration.
	// Startup finishes the legacy backfill before accepting requests; this
	// read takes no writer lock and decodes no record/payload bytes.
	ctx := e.Request().Context()
	cstrs, err := readRepo(ctx, s, repo.Did, func() ([]string, error) {
		cstrs := make([]string, 0, limit)
		// A reference without a revision is of a repo without one. List it rather
		// than omit a blob that a migrating client may not have downloaded yet.
		err := s.db.Raw(ctx, "SELECT DISTINCT blob_cid FROM public_blob_refs WHERE did = ? AND blob_cid > ? AND (rev = '' OR rev > ?) ORDER BY blob_cid LIMIT ?", nil,
			repo.Did, params.String("cursor"), params.String("since"), limit).Scan(&cstrs).Error
		return cstrs, err
	})
	if err != nil {
		return xrpc.Write(e, fmt.Errorf("listing blob references: %w", err))
	}

	var cursor *string
	if len(cstrs) > 0 {
		cursor = &cstrs[len(cstrs)-1]
	}
	return e.JSON(http.StatusOK, ComAtprotoSyncListBlobsResponse{
		Cursor: cursor,
		Cids:   cstrs,
	})
}
