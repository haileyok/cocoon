package server

import (
	"encoding/json"
	"fmt"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

type ComAtprotoRepoCreateRecordInput struct {
	Repo       string          `json:"repo" validate:"required,atproto-did"`
	Collection string          `json:"collection" validate:"required,atproto-nsid"`
	Rkey       *string         `json:"rkey,omitempty"`
	Validate   *bool           `json:"validate,omitempty"`
	Record     json.RawMessage `json:"record" validate:"required"`
	SwapRecord json.RawMessage `json:"swapRecord,omitempty"`
	SwapCommit json.RawMessage `json:"swapCommit,omitempty"`
}

func (s *Server) handleCreateRecord(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleCreateRecord")

	repo := e.Get("repo").(*models.RepoActor)

	var req ComAtprotoRepoCreateRecordInput
	if err := e.Bind(&req); err != nil {
		logger.Error("error binding", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := e.Validate(req); err != nil {
		logger.Error("error validating", "error", err)
		return helpers.InputError(e, nil)
	}

	record, err := parseRecordInput(req.Record, "record")
	if err != nil {
		return recordWriteError(e, logger, err)
	}

	if repo.Repo.Did != req.Repo {
		logger.Warn("mismatched repo/auth")
		return helpers.InputError(e, nil)
	}

	swapCommit, err := parseRepoSwap(req.SwapCommit, false)
	if err != nil {
		return helpers.InputError(e, nil)
	}
	swapRecord, err := parseRepoSwap(req.SwapRecord, false)
	if err != nil {
		return helpers.InputError(e, nil)
	}

	optype := OpTypeCreate
	if swapRecord != nil {
		optype = OpTypeUpdate
	}

	action := actionForOpType(optype)
	if !s.hasRepoScope(e, req.Collection, "create") && !s.hasRepoScope(e, req.Collection, "update") {
		return helpers.InsufficientScopeError(e, fmt.Sprintf("repo:%s?action=%s", req.Collection, action))
	}

	prepared, err := prepareRecord(req.Collection, req.Rkey, record)
	if err != nil {
		return recordWriteError(e, logger, err)
	}

	results, err := s.repoman.applyWrites(ctx, repo.Repo, []Op{
		{
			Type:       optype,
			Collection: req.Collection,
			Rkey:       req.Rkey,
			Validate:   req.Validate,
			prepared:   prepared,
			SwapRecord: swapRecord,
		},
	}, swapCommit, s.repoWriteAuthorization(e))
	if err != nil {
		return recordWriteError(e, logger, err)
	}

	results[0].Type = nil

	return e.JSON(200, results[0])
}
