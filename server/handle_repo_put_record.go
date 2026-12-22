package server

import (
	"encoding/json"
	"fmt"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

type ComAtprotoRepoPutRecordInput struct {
	Repo       string          `json:"repo"`
	Collection string          `json:"collection"`
	Rkey       string          `json:"rkey"`
	Validate   *bool           `json:"validate,omitempty"`
	Record     json.RawMessage `json:"record"`
	SwapRecord json.RawMessage `json:"swapRecord,omitempty"`
	SwapCommit json.RawMessage `json:"swapCommit,omitempty"`
}

func (s *Server) handlePutRecord(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handlePutRecord")

	repo := e.Get("repo").(*models.RepoActor)

	var req ComAtprotoRepoPutRecordInput
	if err := bindRecordWrite(e, "com.atproto.repo.putRecord", &req); err != nil {
		return xrpc.Write(e, err)
	}

	record, err := parseRecordInput(req.Record, "record")
	if err != nil {
		return recordWriteError(e, logger, err)
	}

	if err := s.checkWriteRepo(ctx, req.Repo, repo); err != nil {
		return recordWriteError(e, logger, err)
	}

	swapCommit, err := parseRepoSwap(req.SwapCommit, false)
	if err != nil {
		return helpers.InputError(e, nil)
	}
	swapRecord, err := parseRepoSwap(req.SwapRecord, true)
	if err != nil {
		return helpers.InputError(e, nil)
	}

	optype := OpTypeCreate
	if swapRecord != nil && swapRecord.defined() {
		optype = OpTypeUpdate
	}

	// A put may do either, so it needs both, whether or not the record exists:
	// the answer would otherwise tell a client which records do.
	for _, action := range []string{"create", "update"} {
		if !s.hasRepoScope(e, req.Collection, action) {
			return helpers.InsufficientScopeError(e, fmt.Sprintf("repo:%s?action=%s", req.Collection, action))
		}
	}

	in := recordInput{
		collection: req.Collection, rkey: &req.Rkey, raw: req.Record, record: record, validate: req.Validate, path: ".record",
	}
	if err := s.upgradeProfileBlobs(ctx, repo.Repo.Did, &in); err != nil {
		return recordWriteError(e, logger, err)
	}
	prepared, err := s.repoman.prepareRecord(in)
	if err != nil {
		return recordWriteError(e, logger, err)
	}

	results, err := s.repoman.applyWritesSkipNoop(ctx, repo.Repo, []Op{
		{
			Type:       optype,
			Collection: req.Collection,
			Rkey:       &req.Rkey,
			prepared:   prepared,
			SwapRecord: swapRecord,
			Upsert:     true,
		},
	}, swapCommit, s.repoWriteAuthorization(e))
	if err != nil {
		return recordWriteError(e, logger, err)
	}

	results[0].Type = nil

	return e.JSON(200, results[0])
}
