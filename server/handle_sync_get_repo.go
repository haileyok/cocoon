package server

import (
	"bytes"
	"errors"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/ipfs/go-cid"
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

	rc, err := cid.Cast(urepo.Root)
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

	var blocks []models.Block
	if err := s.db.Raw(ctx, "SELECT * FROM blocks WHERE did = ? ORDER BY rev ASC", nil, urepo.Repo.Did).Scan(&blocks).Error; err != nil {
		return err
	}

	for _, block := range blocks {
		if err := carutil.WriteBlock(buf, block.Cid, block.Value); err != nil {
			return err
		}
	}

	return e.Stream(200, "application/vnd.ipld.car", bytes.NewReader(buf.Bytes()))
}
