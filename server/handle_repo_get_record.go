package server

import (
	"errors"

	"github.com/haileyok/cocoon/internal/helpers"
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

	// repo may be a handle. One no account here holds finds no record.
	did, err := s.resolveRepoIdent(ctx, repo)
	if errors.Is(err, errInvalidRepoIdent) {
		return helpers.InputError(e, nil)
	}
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return helpers.ServerError(e, nil)
	}

	params := []any{did, collection, rkey}
	cidquery := ""

	if cidstr != "" {
		if err := lexsyntax.ValidCID(cidstr); err != nil {
			return err
		}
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
		uri := "at://" + repo + "/" + collection + "/" + rkey
		return e.JSON(400, map[string]string{
			"error":   "RecordNotFound",
			"message": "Could not locate record: " + uri,
		})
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
