package server

import (
	"github.com/Azure/go-autorest/autorest/to"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/labstack/echo/v4"
)

type ComAtprotoSyncListBlobsResponse struct {
	Cursor *string  `json:"cursor,omitempty"`
	Cids   []string `json:"cids"`
}

func (s *Server) handleSyncListBlobs(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleSyncListBlobs")

	did := e.QueryParam("did")
	if did == "" {
		return helpers.InputError(e, nil)
	}

	since := e.QueryParam("since")
	if since != "" {
		if _, err := syntax.ParseTID(since); err != nil {
			return helpers.InputError(e, nil)
		}
	}
	cursor := e.QueryParam("cursor")
	limit, err := getLimitFromContext(e, 500)
	if err != nil || limit < 1 || limit > 1000 {
		return helpers.InputError(e, nil)
	}

	urepo, err := s.getRepoActorByDid(ctx, did)
	if err != nil {
		logger.Error("could not find user for requested blobs", "error", err)
		return helpers.InputError(e, nil)
	}

	if !urepo.Active() && e.Get("inactiveRepoRead") != urepo.Repo.Did {
		return helpers.InputError(e, to.StringPtr("RepoDeactivated"))
	}

	// Like the reference, list distinct public-record references, not uploads.
	// This excludes temporary/space-only blobs and includes referenced blobs
	// even when their payload has not yet arrived during a repository migration.
	// Startup finishes the legacy backfill before accepting requests; this
	// read never takes a writer lock or decodes record/payload bytes.
	cstrs := make([]string, 0, limit)
	// Legacy/backfilled references have unknown revisions. Re-list them rather
	// than omit a blob that a migrating client may not have downloaded yet.
	if err := s.db.Raw(ctx, "SELECT DISTINCT blob_cid FROM public_blob_refs WHERE did = ? AND blob_cid > ? AND (rev = '' OR rev > ?) ORDER BY blob_cid LIMIT ?", nil, did, cursor, since, limit).Scan(&cstrs).Error; err != nil {
		logger.Error("error getting blob references", "error", err)
		return helpers.ServerError(e, nil)
	}

	var newcursor *string
	if len(cstrs) > 0 {
		newcursor = &cstrs[len(cstrs)-1]
	}

	return e.JSON(200, ComAtprotoSyncListBlobsResponse{
		Cursor: newcursor,
		Cids:   cstrs,
	})
}
