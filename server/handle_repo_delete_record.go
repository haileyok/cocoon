package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Azure/go-autorest/autorest/to"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

type ComAtprotoRepoDeleteRecordInput struct {
	Repo       string          `json:"repo" validate:"required,atproto-did"`
	Collection string          `json:"collection" validate:"required,atproto-nsid"`
	Rkey       string          `json:"rkey" validate:"required,atproto-rkey"`
	SwapRecord json.RawMessage `json:"swapRecord,omitempty"`
	SwapCommit json.RawMessage `json:"swapCommit,omitempty"`
}

func (s *Server) handleDeleteRecord(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleDeleteRecord")

	repo := e.Get("repo").(*models.RepoActor)

	var req ComAtprotoRepoDeleteRecordInput
	if err := e.Bind(&req); err != nil {
		logger.Error("error binding", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := e.Validate(req); err != nil {
		logger.Error("error validating", "error", err)
		return helpers.InputError(e, nil)
	}

	if repo.Repo.Did != req.Repo {
		logger.Warn("mismatched repo/auth")
		return helpers.InputError(e, nil)
	}

	if refused, err := refuseInactiveRepoWrite(e, &repo.Repo); refused {
		return err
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

	results, err := s.repoman.applyWrites(ctx, repo.Repo, []Op{
		{
			Type:       OpTypeDelete,
			Collection: req.Collection,
			Rkey:       &req.Rkey,
			SwapRecord: swapRecord,
		},
	}, swapCommit, s.clientRepoWriteAuthorization(e, repo.Repo.Did))
	if err != nil {
		var scopeErr repoScopeError
		if errors.As(err, &scopeErr) {
			return helpers.InsufficientScopeError(e, scopeErr.Error())
		}
		var downErr errAccountTakenDown
		if errors.As(err, &downErr) {
			return helpers.InputError(e, to.StringPtr("AccountTakedown"))
		}
		if errors.Is(err, errAccountDeactivated) {
			return accountDeactivatedError(e)
		}
		if errors.Is(err, errInvalidSwap) {
			return e.JSON(400, map[string]string{"error": "InvalidSwap"})
		}
		logger.Error("error applying writes", "error", err)
		return helpers.ServerError(e, nil)
	}

	results[0].Type = nil
	results[0].Uri = nil
	results[0].Cid = nil
	results[0].ValidationStatus = nil

	return e.JSON(200, results[0])
}
