package server

import (
	"bytes"
	"errors"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/bluesky-social/indigo/carstore"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/ipfs/go-cid"
	cbor "github.com/ipfs/go-ipld-cbor"
	"github.com/ipld/go-car"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

func (s *Server) handleSyncGetRecord(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleSyncGetRecord")

	did := e.QueryParam("did")
	collection := e.QueryParam("collection")
	rkey := e.QueryParam("rkey")

	// Only allocate a persistent repository lock for a local account.
	exists, err := s.accountExists(ctx, did)
	if err != nil {
		logger.Error("error getting repo", "error", err)
		return helpers.ServerError(e, nil)
	}
	if !exists {
		return helpers.InputError(e, to.StringPtr("RepoNotFound"))
	}

	root, blocks, err := s.repoman.getRecordProof(ctx, did, collection, rkey)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		// The account was deleted after the check above.
		return helpers.InputError(e, to.StringPtr("RepoNotFound"))
	}
	if err != nil {
		return err
	}

	buf := new(bytes.Buffer)

	hb, err := cbor.DumpObject(&car.CarHeader{
		Roots:   []cid.Cid{root},
		Version: 1,
	})

	if _, err := carstore.LdWrite(buf, hb); err != nil {
		logger.Error("error writing to car", "error", err)
		return helpers.ServerError(e, nil)
	}

	for _, blk := range blocks {
		if _, err := carstore.LdWrite(buf, blk.Cid().Bytes(), blk.RawData()); err != nil {
			logger.Error("error writing to car", "error", err)
			return helpers.ServerError(e, nil)
		}
	}

	return e.Stream(200, "application/vnd.ipld.car", bytes.NewReader(buf.Bytes()))
}
