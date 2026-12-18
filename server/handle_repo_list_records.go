package server

import (
	"fmt"

	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/internal/yield"
	"github.com/labstack/echo/v4"
)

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

	collection := params.String("collection")
	which := recordsQuery{reverse: params.Bool("reverse")}
	args := []any{repo.Did, collection, repo.Did, repo.Did}
	if cursor := params.String("cursor"); cursor != "" {
		which.after, args = true, append(args, cursor)
	}
	args = append(args, params.Int("limit"))

	ctx := e.Request().Context()
	rows, err := readRepo(ctx, s, repo.Did, func() (*sqliteread.Rows, error) {
		return s.db.ReadAll(ctx, recordsQueries[which], args...)
	})
	if err != nil {
		return xrpc.Write(e, fmt.Errorf("listing records: %w", err))
	}
	defer rows.Close()

	return xrpc.JSONFrom(e, func(b []byte) ([]byte, error) {
		b = append(b, '{')
		// Records are ordered by rkey, and the cursor is the last one's rkey,
		// as in the reference PDS.
		var last []byte
		for rows.Next() {
			last = rows.Bytes()
			rows.Skip(2)
		}
		rows.Rewind()
		if rows.Len() > 0 {
			b = append(b, `"cursor":`...)
			b = lexdata.AppendJSONString(b, last)
			b = append(b, ',')
		}
		b = append(b, `"records":[`...)
		uris := newRecordURIs(repo.Did, collection)
		// A page of small records is done before it's time to let others go on.
		work, looked := yield.Begin(), len(b)
		defer work.End()
		for first := true; rows.Next(); {
			if len(b)-looked > 32<<10 {
				work.Often()
				looked = len(b)
			}
			rkey, cid, value := rows.Bytes(), rows.Bytes(), rows.Bytes()
			before := b
			if !first {
				b = append(b, ',')
			}
			var err error
			if b, err = appendRecord(b, uris.of(rkey), cid, value); err != nil {
				// Written by an older version and refused by the current reader
				// (see storedBlobCids). Leave it out rather than fail the page;
				// the cursor still advances past it.
				s.logger.Warn("skipping unreadable stored record", "did", repo.Did, "collection", collection, "rkey", string(rkey), "error", err)
				b = before
				continue
			}
			first = false
		}
		return append(b, ']', '}'), nil
	})
}

// recordsQuery is which of listRecords' queries it is. Its arguments are the
// DID, the collection, the DID twice, the cursor if after is set, and the limit.
type recordsQuery struct{ reverse, after bool }

var recordsQueries = func() map[recordsQuery]*sqliteread.Query {
	m := map[recordsQuery]*sqliteread.Query{}
	for _, which := range []recordsQuery{{false, false}, {false, true}, {true, false}, {true, true}} {
		order, after := "DESC", "<"
		if which.reverse {
			order, after = "ASC", ">"
		}
		q := "SELECT rkey, cid, value FROM records WHERE did = ? AND nsid = ? AND " + recordNotTakenDown
		if which.after {
			q += " AND rkey " + after + " ?"
		}
		m[which] = sqliteread.NewQuery(q + " ORDER BY rkey " + order + " LIMIT ?")
	}
	return m
}()
