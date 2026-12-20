package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Azure/go-autorest/autorest/to"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/ipfs/go-cid"
	"github.com/labstack/echo/v4"
)

// Only an omitted key asks the server to generate one. JSON null, like
// an empty string, leaves key empty and fails record key validation.
func parseRepoRecordKey(raw json.RawMessage) (*string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var key string
	if err := json.Unmarshal(raw, &key); err != nil {
		return nil, err
	}
	if _, err := syntax.ParseRecordKey(key); err != nil {
		return nil, err
	}
	return &key, nil
}

func parseRepoSwap(raw json.RawMessage, nullable bool) (*cid.Cid, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var value *string
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, err
	}
	if value == nil {
		if !nullable {
			return nil, fmt.Errorf("swap CID cannot be null")
		}
		absent := cid.Undef
		return &absent, nil
	}
	parsed, err := cid.Decode(*value)
	if err != nil {
		return nil, err
	}
	return &parsed, nil
}

type ComAtprotoRepoApplyWritesInput struct {
	Repo       string                          `json:"repo" validate:"required,atproto-did"`
	Validate   *bool                           `json:"validate,omitempty"`
	Writes     []ComAtprotoRepoApplyWritesItem `json:"writes" validate:"min=1"`
	SwapCommit json.RawMessage                 `json:"swapCommit,omitempty"`
}

type ComAtprotoRepoApplyWritesItem struct {
	Type       string          `json:"$type"`
	Collection string          `json:"collection"`
	Rkey       json.RawMessage `json:"rkey,omitempty"`
	Value      *MarshalableMap `json:"value,omitempty"`
}

type ComAtprotoRepoApplyWritesOutput struct {
	Commit  RepoCommit         `json:"commit"`
	Results []ApplyWriteResult `json:"results"`
}

func (s *Server) handleApplyWrites(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleRepoApplyWrites")

	var req ComAtprotoRepoApplyWritesInput
	if err := e.Bind(&req); err != nil {
		logger.Error("error binding", "error", err)
		return helpers.InputError(e, nil)
	}

	if err := e.Validate(req); err != nil {
		logger.Error("error validating", "error", err)
		return helpers.InputError(e, nil)
	}

	repo := e.Get("repo").(*models.RepoActor)

	if repo.Repo.Did != req.Repo {
		logger.Warn("mismatched repo/auth")
		return helpers.InputError(e, nil)
	}

	swapCommit, err := parseRepoSwap(req.SwapCommit, false)
	if err != nil {
		return helpers.InputError(e, nil)
	}

	ops := make([]Op, 0, len(req.Writes))
	for _, item := range req.Writes {
		kind := OpType(item.Type)
		rkey, err := parseRepoRecordKey(item.Rkey)
		if err != nil || (rkey == nil && kind != OpTypeCreate) {
			return helpers.InputError(e, nil)
		}
		switch kind {
		case OpTypeCreate, OpTypeUpdate:
			if _, err := syntax.ParseNSID(item.Collection); err != nil || item.Value == nil {
				return helpers.InputError(e, nil)
			}
		case OpTypeDelete:
			// Older repos may contain collections that aren't valid NSIDs.
			if item.Collection == "" {
				return helpers.InputError(e, nil)
			}
		default:
			return helpers.InputError(e, nil)
		}
		ops = append(ops, Op{
			Type:       kind,
			Collection: item.Collection,
			Rkey:       rkey,
			Record:     item.Value,
		})
	}

	for _, op := range ops {
		action := actionForOpType(op.Type)
		allowed := s.hasRepoScope(e, op.Collection, action)
		if op.Type == OpTypeCreate || op.Type == OpTypeUpdate {
			allowed = s.hasRepoScope(e, op.Collection, "create") || s.hasRepoScope(e, op.Collection, "update")
		}
		if !allowed {
			return helpers.InsufficientScopeError(e, fmt.Sprintf("repo:%s?action=%s", op.Collection, action))
		}
	}

	results, err := s.repoman.applyWrites(ctx, repo.Repo, ops, swapCommit, s.repoWriteAuthorization(e))
	if err != nil {
		var scopeErr repoScopeError
		if errors.As(err, &scopeErr) {
			return helpers.InsufficientScopeError(e, scopeErr.Error())
		}
		var downErr errAccountTakenDown
		if errors.As(err, &downErr) {
			return helpers.InputError(e, to.StringPtr("AccountTakedown"))
		}
		if errors.Is(err, errInvalidSwap) {
			return e.JSON(400, map[string]string{"error": "InvalidSwap"})
		}
		logger.Error("error applying writes", "error", err)
		return helpers.ServerError(e, nil)
	}

	commit := *results[0].Commit

	for i := range results {
		results[i].Commit = nil
	}

	return e.JSON(200, ComAtprotoRepoApplyWritesOutput{
		Commit:  commit,
		Results: results,
	})
}
