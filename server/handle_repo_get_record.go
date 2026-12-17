package server

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"

	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/lexsyntax"
)

type ComAtprotoRepoGetRecordResponse struct {
	Uri   string         `json:"uri"`
	Cid   string         `json:"cid"`
	Value map[string]any `json:"value"`
}

func (s *Server) handleRepoGetRecord(e echo.Context) error {
	ctx := e.Request().Context()

	repo := e.QueryParam("repo")
	collection := e.QueryParam("collection")
	rkey := e.QueryParam("rkey")
	cidstr := e.QueryParam("cid")

	if cidstr != "" {
		if err := lexsyntax.ValidCID(cidstr); err != nil {
			return xrpc.InvalidRequest(e, fmt.Sprintf("Invalid com.atproto.repo.getRecord params: Invalid CID string (got %q)", cidstr))
		}
	}

	// repo may be a handle.
	did, err := s.repoParamDid(e, repo)
	if repo == "" || errors.Is(err, errInvalidRepoIdent) {
		return helpers.InputError(e, nil)
	}
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return helpers.ServerError(e, nil)
	}
	if err != nil || e.Get(repoNotServedKey) != nil {
		return s.getRecordElsewhere(e)
	}

	params := []any{did, collection, rkey}
	cidquery := ""

	if cidstr != "" {
		params = append(params, cidstr)
		cidquery = " AND cid = ?"
	}

	var record models.Record
	if err := s.db.Raw(ctx, "SELECT * FROM records WHERE did = ? AND nsid = ? AND rkey = ?"+cidquery, nil, params...).Scan(&record).Error; err != nil {
		return helpers.ServerError(e, nil)
	}

	// A zero-row Scan leaves record zero-valued without an error, so an empty
	// Did means the record is not stored on this PDS.
	if record.Did == "" {
		return xrpc.Fail(e, http.StatusBadRequest, "RecordNotFound",
			"Could not locate record: at://"+did+"/"+collection+"/"+rkey)
	}

	val, err := lexdata.DecodeStoredRecord(record.Value)
	if err != nil {
		s.logger.Warn("stored record is unreadable", "did", record.Did, "collection", record.Nsid, "rkey", record.Rkey, "error", err)
		return helpers.ServerError(e, nil)
	}

	return e.JSON(200, ComAtprotoRepoGetRecordResponse{
		Uri:   "at://" + record.Did + "/" + record.Nsid + "/" + record.Rkey,
		Cid:   record.Cid,
		Value: val,
	})
}

// getRecordElsewhere asks an AppView for a record of a repo that isn't served
// here: our own, or the one the client names. It goes without a service token,
// as the request needs no session.
func (s *Server) getRecordElsewhere(e echo.Context) error {
	const method = "com.atproto.repo.getRecord"
	if s.config.FallbackProxy == "" {
		return xrpc.InvalidRequest(e, "Could not locate record")
	}
	target, err := s.proxyTargetFor(e.Request(), method)
	if err != nil {
		return s.writeProxyError(e, err)
	}
	return s.forward(e, target, target.did, method)
}
