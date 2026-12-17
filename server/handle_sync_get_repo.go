package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

func (s *Server) handleSyncGetRepo(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleSyncGetRepo")

	did := e.QueryParam("did")
	if did == "" {
		return helpers.InputError(e, nil)
	}

	head := e.Request().Method == http.MethodHead
	buf := new(bytes.Buffer)
	ok := false
	if !head {
		var err error
		if ok, err = s.writeRepoCAR(ctx, buf, did); err != nil {
			logger.Error("error reading repo", "error", err)
			return helpers.ServerError(e, nil)
		}
	}
	if ok {
		return e.Stream(200, "application/vnd.ipld.car", bytes.NewReader(buf.Bytes()))
	}

	// The read found no head, or no blocks. Answer as the account stands.
	urepo, err := s.getRepoActorByDid(ctx, did)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return helpers.InputError(e, to.StringPtr("RepoNotFound"))
	}
	if err != nil {
		s.logger.Error("error looking up repo", "endpoint", "com.atproto.sync.getRepo", "error", err)
		return helpers.ServerError(e, nil)
	}
	if _, err := repoRootCID(urepo.Root); err != nil {
		return err
	}
	if head {
		// There is a repo. Its size isn't known without reading it all.
		return e.Blob(200, "application/vnd.ipld.car", nil)
	}
	// A head now, but the read found none, or no blocks with it: the first
	// commit landed after the read, or the blocks are missing.
	logger.Error("repo has a head but no blocks were read with it", "did", did)
	return helpers.ServerError(e, nil)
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
