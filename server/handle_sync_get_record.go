package server

import (
	"bytes"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/ipfscompat"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

func (s *Server) handleSyncGetRecord(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleSyncGetRecord")

	did := e.QueryParam("did")
	collection := e.QueryParam("collection")
	rkey := e.QueryParam("rkey")

	var urepo models.Repo
	if err := s.db.Raw(ctx, "SELECT * FROM repos WHERE did = ?", nil, did).Scan(&urepo).Error; err != nil {
		logger.Error("error getting repo", "error", err)
		return helpers.ServerError(e, nil)
	}

	root, blocks, err := s.repoman.getRecordProof(ctx, urepo, collection, rkey)
	if err != nil {
		return err
	}

	buf := new(bytes.Buffer)

	rootCID, err := ipfscompat.FromIPFS(root)
	if err != nil {
		logger.Error("error converting proof root", "error", err)
		return helpers.ServerError(e, nil)
	}
	hb, err := carutil.Header(rootCID)
	if err != nil {
		logger.Error("error encoding car header", "error", err)
		return helpers.ServerError(e, nil)
	}

	if _, err := buf.Write(hb); err != nil {
		logger.Error("error writing to car", "error", err)
		return helpers.ServerError(e, nil)
	}

	for _, blk := range blocks {
		if err := carutil.WriteBlock(buf, blk.Cid().Bytes(), blk.RawData()); err != nil {
			logger.Error("error writing to car", "error", err)
			return helpers.ServerError(e, nil)
		}
	}

	return e.Stream(200, "application/vnd.ipld.car", bytes.NewReader(buf.Bytes()))
}
