package server

import (
	"bytes"
	"errors"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/bluesky-social/indigo/carstore"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/ipfs/go-cid"
	cbor "github.com/ipfs/go-ipld-cbor"
	"github.com/ipld/go-car"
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

	hb, err := cbor.DumpObject(&car.CarHeader{
		Roots:   []cid.Cid{rc},
		Version: 1,
	})

	buf := new(bytes.Buffer)

	if _, err := carstore.LdWrite(buf, hb); err != nil {
		logger.Error("error writing to car", "error", err)
		return helpers.ServerError(e, nil)
	}

	var blocks []models.Block
	if err := s.db.Raw(ctx, "SELECT * FROM blocks WHERE did = ? ORDER BY rev ASC", nil, urepo.Repo.Did).Scan(&blocks).Error; err != nil {
		return err
	}

	for _, block := range blocks {
		if _, err := carstore.LdWrite(buf, block.Cid, block.Value); err != nil {
			return err
		}
	}

	return e.Stream(200, "application/vnd.ipld.car", bytes.NewReader(buf.Bytes()))
}
