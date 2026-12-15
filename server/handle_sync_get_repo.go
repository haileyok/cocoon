package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"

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

	urepo, err := s.getRepoActorByDid(ctx, did)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return helpers.InputError(e, to.StringPtr("RepoNotFound"))
	}
	if err != nil {
		s.logger.Error("error looking up repo", "endpoint", "com.atproto.sync.getRepo", "error", err)
		return helpers.ServerError(e, nil)
	}

	rc, err := repoRootCID(urepo.Root)
	if err != nil {
		return err
	}

	hb, err := carutil.Header(rc)
	if err != nil {
		logger.Error("error encoding car header", "error", err)
		return helpers.ServerError(e, nil)
	}

	buf := new(bytes.Buffer)

	if _, err := buf.Write(hb); err != nil {
		logger.Error("error writing to car", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := s.writeRepoBlocks(ctx, buf, urepo.Repo.Did); err != nil {
		logger.Error("error reading repo blocks", "error", err)
		return err
	}

	return e.Stream(200, "application/vnd.ipld.car", bytes.NewReader(buf.Bytes()))
}

// writeRepoBlocks appends every stored block of did to w as CAR block
// sections, oldest rev first. It reads rows directly rather than through
// gorm structs: for a large repo, decoding hundreds of thousands of rows into
// models.Block dominated getRepo's time.
func (s *Server) writeRepoBlocks(ctx context.Context, w io.Writer, did string) error {
	rows, err := s.db.Raw(ctx, "SELECT cid, value FROM blocks WHERE did = ? ORDER BY rev ASC", nil, did).Rows()
	if err != nil {
		return err
	}
	defer rows.Close()
	var cid, value sql.RawBytes
	for rows.Next() {
		if err := rows.Scan(&cid, &value); err != nil {
			return err
		}
		if err := carutil.WriteBlock(w, cid, value); err != nil {
			return err
		}
	}
	return rows.Err()
}
