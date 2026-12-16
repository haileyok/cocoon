package server

import (
	"errors"
	"strconv"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

type ComAtprotoRepoListRecordsRequest struct {
	Repo       string `query:"repo" validate:"required"`
	Collection string `query:"collection" validate:"required,atproto-nsid"`
	Limit      int64  `query:"limit"`
	Cursor     string `query:"cursor"`
	Reverse    bool   `query:"reverse"`
}

type ComAtprotoRepoListRecordsResponse struct {
	Cursor  *string                               `json:"cursor,omitempty"`
	Records []ComAtprotoRepoListRecordsRecordItem `json:"records"`
}

type ComAtprotoRepoListRecordsRecordItem struct {
	Uri   string         `json:"uri"`
	Cid   string         `json:"cid"`
	Value map[string]any `json:"value"`
}

func getLimitFromContext(e echo.Context, def int) (int, error) {
	limit := def
	limitstr := e.QueryParam("limit")

	if limitstr != "" {
		l64, err := strconv.ParseInt(limitstr, 10, 32)
		if err != nil {
			return 0, err
		}
		limit = int(l64)
	}

	return limit, nil
}

func (s *Server) handleListRecords(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleListRecords")

	var req ComAtprotoRepoListRecordsRequest
	if err := bindQuery(e, &req); err != nil {
		logger.Error("could not bind list records request", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := e.Validate(req); err != nil {
		return helpers.InputError(e, nil)
	}

	// The lexicon allows a limit from 1 to 100.
	limit, err := getLimitFromContext(e, 50)
	if err != nil || limit < 1 || limit > 100 {
		return helpers.InputError(e, nil)
	}

	sort := "DESC"
	dir := "<"
	cursorquery := ""

	if req.Reverse {
		sort = "ASC"
		dir = ">"
	}

	// A repo this PDS doesn't host is InvalidRequest, as in the reference
	// (repo/listRecords.ts), not an empty page: an empty page says the
	// collection is empty, which nobody here can know.
	did, err := s.resolveRepoIdent(ctx, req.Repo)
	if err == nil {
		_, err = s.getRepoActorByDid(ctx, did)
	}
	if errors.Is(err, errInvalidRepoIdent) {
		return helpers.InputError(e, nil)
	}
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "Could not find repo: " + req.Repo})
		}
		logger.Error("error looking up repo", "error", err)
		return helpers.ServerError(e, nil)
	}

	params := []any{did, req.Collection}
	if req.Cursor != "" {
		params = append(params, req.Cursor)
		cursorquery = "AND rkey " + dir + " ?"
	}
	params = append(params, limit)

	var records []models.Record
	if err := s.db.Raw(ctx, "SELECT * FROM records WHERE did = ? AND nsid = ? "+cursorquery+" ORDER BY rkey "+sort+" limit ?", nil, params...).Scan(&records).Error; err != nil {
		logger.Error("error getting records", "error", err)
		return helpers.ServerError(e, nil)
	}

	items := []ComAtprotoRepoListRecordsRecordItem{}
	for _, r := range records {
		val, err := lexdata.DecodeStoredRecord(r.Value)
		if err != nil {
			// Written by an older version and refused by the current reader
			// (see storedBlobCids). Leave it out rather than fail the page;
			// the cursor still advances past it.
			logger.Warn("skipping unreadable stored record", "did", r.Did, "collection", r.Nsid, "rkey", r.Rkey, "error", err)
			continue
		}

		items = append(items, ComAtprotoRepoListRecordsRecordItem{
			Uri:   "at://" + r.Did + "/" + r.Nsid + "/" + r.Rkey,
			Cid:   r.Cid,
			Value: val,
		})
	}

	// Records are ordered by rkey, and the cursor is the last one's rkey, as
	// in the reference PDS.
	var newcursor *string
	if len(records) > 0 {
		newcursor = to.StringPtr(records[len(records)-1].Rkey)
	}

	return e.JSON(200, ComAtprotoRepoListRecordsResponse{
		Cursor:  newcursor,
		Records: items,
	})
}
