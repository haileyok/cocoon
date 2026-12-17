package server

import (
	"fmt"
	"net/http"

	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

type ComAtprotoRepoGetRecordResponse struct {
	Uri   string         `json:"uri"`
	Cid   string         `json:"cid"`
	Value map[string]any `json:"value"`
}

func (s *Server) handleRepoGetRecord(e echo.Context) error {
	params, err := xrpc.GetParams(e, "com.atproto.repo.getRecord")
	if err != nil {
		return xrpc.Write(e, err)
	}
	collection, rkey, cid := params.String("collection"), params.String("rkey"), params.String("cid")

	repo, err := s.repoForRead(e, params.String("repo"))
	if isRepoUnavailable(err) {
		return s.getRecordElsewhere(e)
	}
	if err != nil {
		return xrpc.Write(e, err)
	}

	query, args := "SELECT * FROM records WHERE did = ? AND nsid = ? AND rkey = ?", []any{repo.Did, collection, rkey}
	if cid != "" {
		query, args = query+" AND cid = ?", append(args, cid)
	}
	operator, err := s.readerIsOperator(e)
	if err != nil {
		return xrpc.Write(e, err)
	}
	if !operator {
		query, args = query+" AND "+notTakenDown, append(args, repo.Did, collection+"/"+rkey)
	}
	ctx := e.Request().Context()
	record, err := readRepo(ctx, s, repo.Did, func() (record models.Record, err error) {
		err = s.db.Raw(ctx, query, nil, args...).Scan(&record).Error
		return record, err
	})
	if err != nil {
		return xrpc.Write(e, fmt.Errorf("reading record: %w", err))
	}

	// A zero-row Scan leaves record zero-valued without an error, so an empty
	// Did means the record is not stored on this PDS.
	if record.Did == "" {
		return xrpc.Fail(e, http.StatusBadRequest, "RecordNotFound",
			"Could not locate record: at://"+repo.Did+"/"+collection+"/"+rkey)
	}

	val, err := lexdata.DecodeStoredRecord(record.Value)
	if err != nil {
		s.logger.Warn("stored record is unreadable", "did", record.Did, "collection", record.Nsid, "rkey", record.Rkey, "error", err)
		return xrpc.InternalError(e, nil)
	}

	return e.JSON(http.StatusOK, ComAtprotoRepoGetRecordResponse{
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
