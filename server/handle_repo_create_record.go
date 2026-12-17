package server

import (
	"encoding/json"
	"fmt"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

type ComAtprotoRepoCreateRecordInput struct {
	Repo       string          `json:"repo"`
	Collection string          `json:"collection"`
	Rkey       *string         `json:"rkey,omitempty"`
	Validate   *bool           `json:"validate,omitempty"`
	Record     json.RawMessage `json:"record"`
	SwapCommit json.RawMessage `json:"swapCommit,omitempty"`
}

func (s *Server) handleCreateRecord(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleCreateRecord")

	repo := e.Get("repo").(*models.RepoActor)

	var req ComAtprotoRepoCreateRecordInput
	if err := bindRecordWrite(e, "com.atproto.repo.createRecord", &req); err != nil {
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

	if !s.hasRepoScope(e, req.Collection, "create") {
		return helpers.InsufficientScopeError(e, fmt.Sprintf("repo:%s?action=create", req.Collection))
	}

	prepared, err := s.repoman.prepareRecord(recordInput{
		collection: req.Collection, rkey: req.Rkey, raw: req.Record, record: record, validate: req.Validate, path: ".record",
	})
	if err != nil {
		return recordWriteError(e, logger, err)
	}

	results, err := s.repoman.applyWrites(ctx, repo.Repo, []Op{
		{
			Type:       OpTypeCreate,
			Collection: req.Collection,
			Rkey:       &prepared.rkey,
			prepared:   prepared,
			// As in the reference, the only place where duplicates go.
			onePerSubject: req.Validate == nil || *req.Validate,
		},
	}, swapCommit, s.repoWriteAuthorization(e))
	if err != nil {
		return recordWriteError(e, logger, err)
	}

	// The deletes of duplicates come first.
	created := results[len(results)-1]
	created.Type = nil

	return e.JSON(200, created)
}
