package server

import (
	"fmt"
	"net/http"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

type ComAtprotoRepoListRecordsResponse struct {
	Cursor  *string                               `json:"cursor,omitempty"`
	Records []ComAtprotoRepoListRecordsRecordItem `json:"records"`
}

type ComAtprotoRepoListRecordsRecordItem struct {
	Uri   string         `json:"uri"`
	Cid   string         `json:"cid"`
	Value map[string]any `json:"value"`
}

func (s *Server) handleListRecords(e echo.Context) error {
	params, err := xrpc.GetParams(e, "com.atproto.repo.listRecords")
	if err != nil {
		return xrpc.Write(e, err)
	}
	ident := params.String("repo")

	// A repo that isn't served here is an error, as in the reference
	// (repo/listRecords.ts), not an empty page: an empty page says the
	// collection is empty, which nobody here can know. Why it isn't served is
	// not said.
	repo, err := s.repoForRead(e, ident)
	if isRepoUnavailable(err) {
		return xrpc.InvalidRequest(e, "Could not find repo: "+ident)
	}
	if err != nil {
		return xrpc.Write(e, err)
	}

	order, after := "DESC", "<"
	if params.Bool("reverse") {
		order, after = "ASC", ">"
	}
	query, args := "SELECT * FROM records WHERE did = ? AND nsid = ? AND "+recordNotTakenDown, []any{repo.Did, params.String("collection"), repo.Did}
	if cursor := params.String("cursor"); cursor != "" {
		query, args = query+" AND rkey "+after+" ?", append(args, cursor)
	}
	query, args = query+" ORDER BY rkey "+order+" LIMIT ?", append(args, params.Int("limit"))

	ctx := e.Request().Context()
	records, err := readRepo(ctx, s, repo.Did, func() (records []models.Record, err error) {
		err = s.db.Raw(ctx, query, nil, args...).Scan(&records).Error
		return records, err
	})
	if err != nil {
		return xrpc.Write(e, fmt.Errorf("listing records: %w", err))
	}

	items := []ComAtprotoRepoListRecordsRecordItem{}
	for _, r := range records {
		val, err := lexdata.DecodeStoredRecord(r.Value)
		if err != nil {
			// Written by an older version and refused by the current reader
			// (see storedBlobCids). Leave it out rather than fail the page;
			// the cursor still advances past it.
			s.logger.Warn("skipping unreadable stored record", "did", r.Did, "collection", r.Nsid, "rkey", r.Rkey, "error", err)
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

	return e.JSON(http.StatusOK, ComAtprotoRepoListRecordsResponse{
		Cursor:  newcursor,
		Records: items,
	})
}
