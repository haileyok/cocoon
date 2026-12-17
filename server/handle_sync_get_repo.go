package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
)

func (s *Server) handleSyncGetRepo(e echo.Context) error {
	params, err := xrpc.GetParams(e, "com.atproto.sync.getRepo")
	if err != nil {
		return xrpc.Write(e, err)
	}
	did := params.String("did")
	repo, err := s.repoForRead(e, did)
	if err != nil {
		return xrpc.Write(e, err)
	}
	if _, err := repo.head(); errors.Is(err, errNoRepoRoot) {
		return xrpc.InvalidRequest(e, "Could not find repo for DID: "+did)
	} else if err != nil {
		return xrpc.InternalError(e, err)
	}
	if e.Request().Method == http.MethodHead {
		// The size isn't known without reading it all.
		return e.Blob(http.StatusOK, carType, nil)
	}

	buf := new(bytes.Buffer)
	ok, err := s.writeRepoCAR(e.Request().Context(), buf, repo.Did)
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("reading repo: %w", err))
	}
	if !ok {
		// Either the account was deleted just now, or its blocks are missing.
		if _, err := s.repoForRead(e, did); err != nil {
			return xrpc.Write(e, err)
		}
		return xrpc.InternalError(e, errors.New("repo has a head but no blocks were read with it"))
	}
	return e.Blob(http.StatusOK, carType, buf.Bytes())
}

// writeRepoCAR writes did's repo to w as a CAR: a header naming the head
// commit, then every stored block of did, oldest rev first. It reports false,
// having written nothing, when it finds no head or no blocks.
//
// The head and the blocks come from one statement, so from one snapshot, on
// SQLite and on Postgres. A write commits its new head and deletes the
// blocks the old head no longer shares in one transaction, so a head read
// in a statement of its own could be paired with blocks from after it was
// replaced: a CAR missing its own commit. The head is an uncorrelated scalar
// subquery, which both databases evaluate once, so the blocks are still read
// in order straight off idx_blocks_by_rev. A join from repos to blocks reads
// one snapshot too, but sorts every block: on Postgres always, and on SQLite
// once ANALYZE has seen a repos table of one row.
//
// It reads rows directly rather than through gorm structs: for a large repo,
// decoding hundreds of thousands of rows into models.Block dominated
// getRepo's time.
func (s *Server) writeRepoCAR(ctx context.Context, w io.Writer, did string) (bool, error) {
	rows, err := s.db.Raw(ctx, repoCARQuery, nil, did, did).Rows()
	if err != nil {
		return false, err
	}
	defer rows.Close()
	var root, cid, value sql.RawBytes
	headed := false
	for rows.Next() {
		if err := rows.Scan(&root, &cid, &value); err != nil {
			return false, err
		}
		if !headed {
			rc, err := repoRootCID(root)
			if err != nil {
				// No repo row, or no head: the caller tells which.
				return false, nil
			}
			hb, err := carutil.Header(rc)
			if err != nil {
				return false, err
			}
			if _, err := w.Write(hb); err != nil {
				return false, err
			}
			headed = true
		}
		if err := carutil.WriteBlock(w, cid, value); err != nil {
			return false, err
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	return headed, nil
}

// repoCARQuery is writeRepoCAR's one statement. It takes did twice.
const repoCARQuery = "SELECT (SELECT root FROM repos WHERE did = ?) AS root, cid, value FROM blocks WHERE did = ? ORDER BY rev ASC"
