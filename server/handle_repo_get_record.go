package server

import (
	"fmt"
	"net/http"

	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
)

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

	operator, err := s.readerIsOperator(e)
	if err != nil {
		return xrpc.Write(e, err)
	}
	var which recordQuery
	args := []any{repo.Did, collection, rkey}
	if cid != "" {
		which.withCid, args = true, append(args, cid)
	}
	if !operator {
		which.notTakenDown, args = true, append(args, repo.Did, collection+"/"+rkey)
	}
	ctx := e.Request().Context()
	rows, err := readRepo(ctx, s, repo.Did, func() (*sqliteread.Rows, error) {
		return s.db.ReadAll(ctx, recordQueries[which], args...)
	})
	if err != nil {
		return xrpc.Write(e, fmt.Errorf("reading record: %w", err))
	}
	defer rows.Close()
	if !rows.Next() {
		return xrpc.Fail(e, http.StatusBadRequest, "RecordNotFound",
			"Could not locate record: at://"+repo.Did+"/"+collection+"/"+rkey)
	}
	storedCid, value := rows.Bytes(), rows.Bytes()

	var unreadable error
	err = xrpc.JSONFrom(e, func(b []byte) ([]byte, error) {
		b, unreadable = appendRecord(b, []byte("at://"+repo.Did+"/"+collection+"/"+rkey), storedCid, value)
		return b, unreadable
	})
	if unreadable != nil {
		s.logger.Warn("stored record is unreadable", "did", repo.Did, "collection", collection, "rkey", rkey, "error", unreadable)
		return xrpc.InternalError(e, nil)
	}
	return err
}

// recordQuery is which conditions getRecord's query has, in the order of their
// arguments, which come after the record's DID, collection and rkey.
type recordQuery struct{ withCid, notTakenDown bool }

var recordQueries = func() map[recordQuery]*sqliteread.Query {
	m := map[recordQuery]*sqliteread.Query{}
	for _, which := range []recordQuery{{false, false}, {false, true}, {true, false}, {true, true}} {
		q := "SELECT cid, value FROM records WHERE did = ? AND nsid = ? AND rkey = ?"
		if which.withCid {
			q += " AND cid = ?"
		}
		if which.notTakenDown {
			q += " AND " + notTakenDown
		}
		m[which] = sqliteread.NewQuery(q)
	}
	return m
}()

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
