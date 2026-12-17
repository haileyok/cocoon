package server

import (
	"encoding/json"
	"fmt"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

type ComAtprotoRepoDeleteRecordInput struct {
	Repo       string          `json:"repo"`
	Collection string          `json:"collection"`
	Rkey       string          `json:"rkey"`
	SwapRecord json.RawMessage `json:"swapRecord,omitempty"`
	SwapCommit json.RawMessage `json:"swapCommit,omitempty"`
}

func (s *Server) handleDeleteRecord(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleDeleteRecord")

	repo := e.Get("repo").(*models.RepoActor)

	var req ComAtprotoRepoDeleteRecordInput
	if err := xrpc.Bind(e, "com.atproto.repo.deleteRecord", &req); err != nil {
		return xrpc.Write(e, err)
	}

	if err := s.checkWriteRepo(ctx, req.Repo, repo); err != nil {
		return recordWriteError(e, logger, err)
	}

	if !s.hasRepoScope(e, req.Collection, "delete") {
		return helpers.InsufficientScopeError(e, fmt.Sprintf("repo:%s?action=delete", req.Collection))
	}

	swapCommit, err := parseRepoSwap(req.SwapCommit, false)
	if err != nil {
		return helpers.InputError(e, nil)
	}
	swapRecord, err := parseRepoSwap(req.SwapRecord, false)
	if err != nil {
		return helpers.InputError(e, nil)
	}

	results, err := s.repoman.applyWritesSkipNoop(ctx, repo.Repo, []Op{
		{
			Type:       OpTypeDelete,
			Collection: req.Collection,
			Rkey:       &req.Rkey,
			SwapRecord: swapRecord,
		},
	}, swapCommit, s.repoWriteAuthorization(e))
	if err != nil {
		return recordWriteError(e, logger, err)
	}

	results[0].Type = nil
	results[0].Uri = nil
	results[0].Cid = nil
	results[0].ValidationStatus = nil

	return e.JSON(200, results[0])
}
