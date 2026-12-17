package server

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/scopes"
	"github.com/labstack/echo/v4"
)

// repoSwap is a swapRecord or swapCommit value. A nil *repoSwap means
// unchecked.
type repoSwap struct {
	// key is the CID as parsed. It may be one atmos cannot represent (a
	// CIDv0, another codec or hash); it then simply matches nothing cocoon
	// stores, as with go-cid.
	key cidutil.Key
	// absent: a null swapRecord, the record must not exist.
	absent bool
}

// matches reports whether the swap holds for the current value, nil when
// there is none. It is go-cid's comparison: (current == nil && !defined) or
// equal bytes.
func (s *repoSwap) matches(current *cidutil.Key) bool {
	if s.absent {
		return current == nil
	}
	return current != nil && !current.IsZero() && *current == s.key
}

// defined reports whether the swap names a CID, as go-cid's Defined did:
// true for every non-null swap.
func (s *repoSwap) defined() bool { return !s.absent }

func parseRepoSwap(raw json.RawMessage, nullable bool) (*repoSwap, error) {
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
		return &repoSwap{absent: true}, nil
	}
	key, err := cidutil.DecodeKey(*value)
	if err != nil {
		return nil, err
	}
	return &repoSwap{key: key}, nil
}

type ComAtprotoRepoApplyWritesInput struct {
	Repo       string                          `json:"repo" validate:"required"`
	Validate   *bool                           `json:"validate,omitempty"`
	Writes     []ComAtprotoRepoApplyWritesItem `json:"writes" validate:"dive"`
	SwapCommit json.RawMessage                 `json:"swapCommit,omitempty"`
}

type ComAtprotoRepoApplyWritesItem struct {
	Type string `json:"$type"`
	// Checked by RepoMan.applyWrites: an NSID for creates and updates, any
	// valid MST key for deletes (older cocoon stored other collections).
	Collection string          `json:"collection" validate:"required"`
	Rkey       *string         `json:"rkey,omitempty"`
	Value      json.RawMessage `json:"value,omitempty"`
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
		return helpers.ServerError(e, nil)
	}

	if err := e.Validate(req); err != nil || req.Writes == nil {
		logger.Error("error validating", "error", err)
		return helpers.InputError(e, nil)
	}

	repo := e.Get("repo").(*models.RepoActor)

	if err := s.checkWriteRepo(ctx, req.Repo, repo); err != nil {
		return recordWriteError(e, logger, err)
	}

	swapCommit, err := parseRepoSwap(req.SwapCommit, false)
	if err != nil {
		return helpers.InputError(e, nil)
	}

	if len(req.Writes) > maxWrites {
		return recordWriteError(e, logger, errTooManyWrites)
	}
	ops := make([]Op, 0, len(req.Writes))
	for i, item := range req.Writes {
		op := Op{Type: OpType(item.Type), Collection: item.Collection, Rkey: item.Rkey}
		if op.Type != OpTypeDelete && len(item.Value) > 0 {
			record, err := parseRecordInput(item.Value, fmt.Sprintf("writes[%d].value", i))
			if err != nil {
				return recordWriteError(e, logger, err)
			}
			if op.prepared, err = prepareRecord(op.Collection, op.Rkey, record); err != nil {
				return recordWriteError(e, logger, err)
			}
		}
		ops = append(ops, op)
	}

	// Refuse a malformed batch (unknown action, bad key) before the scope
	// check, so even a client with no repo scope gets a 400.
	if err := checkWriteKeys(ops); err != nil {
		return recordWriteError(e, logger, err)
	}

	// An empty batch still makes a commit, but no write asks for a scope. The
	// reference lets any client do that; here it takes some repo permission.
	if len(ops) == 0 && !s.hasAnyRepoScope(e) {
		return helpers.InsufficientScopeError(e, "repo:*")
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

	results, commit, err := s.repoman.applyWritesMode(ctx, repo.Repo, ops, swapCommit, s.repoWriteAuthorization(e), false)
	if err != nil {
		return recordWriteError(e, logger, err)
	}

	for i := range results {
		results[i].Commit = nil
	}

	return e.JSON(200, ComAtprotoRepoApplyWritesOutput{
		Commit:  *commit,
		Results: results,
	})
}

// hasAnyRepoScope reports whether the caller may make some write to some
// collection.
func (s *Server) hasAnyRepoScope(e echo.Context) bool {
	if s.hasRepoScope(e, "*", "create") {
		return true
	}
	if e.Get("credentialKind") != credentialOAuth {
		return false
	}
	granted, _ := e.Get("scopes").([]string)
	return slices.ContainsFunc(granted, func(tok string) bool {
		sc, err := scopes.Parse(tok)
		return err == nil && sc.Resource == scopes.ResourceRepo
	})
}
