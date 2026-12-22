package server

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/xrpc"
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
	Repo       string                          `json:"repo"`
	Validate   *bool                           `json:"validate,omitempty"`
	Writes     []ComAtprotoRepoApplyWritesItem `json:"writes"`
	SwapCommit json.RawMessage                 `json:"swapCommit,omitempty"`
}

type ComAtprotoRepoApplyWritesItem struct {
	Type       string          `json:"$type"`
	Collection string          `json:"collection"`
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
	if err := bindRecordWrite(e, "com.atproto.repo.applyWrites", &req); err != nil {
		return xrpc.Write(e, err)
	}

	repo := e.Get("repo").(*models.RepoActor)

	// The order of the checks is the reference's.
	records := make([]*lexdata.Object, len(req.Writes))
	for i, w := range req.Writes {
		if OpType(w.Type) == OpTypeDelete {
			continue
		}
		var err error
		if records[i], err = parseRecordInput(w.Value, fmt.Sprintf("writes[%d].value", i)); err != nil {
			return recordWriteError(e, logger, err)
		}
	}

	if err := s.checkWriteRepo(ctx, req.Repo, repo); err != nil {
		return recordWriteError(e, logger, err)
	}

	if len(req.Writes) > maxWrites {
		return recordWriteError(e, logger, errTooManyWrites)
	}

	// An empty batch still makes a commit, but no write asks for a scope. The
	// reference lets any client do that; here it takes some repo permission.
	if len(req.Writes) == 0 && !s.hasAnyRepoScope(e) {
		return helpers.InsufficientScopeError(e, "repo:*")
	}
	for _, w := range req.Writes {
		if action := actionForOpType(OpType(w.Type)); !s.hasRepoScope(e, w.Collection, action) {
			return helpers.InsufficientScopeError(e, fmt.Sprintf("repo:%s?action=%s", w.Collection, action))
		}
	}

	ops := make([]Op, len(req.Writes))
	for i, w := range req.Writes {
		ops[i] = Op{Type: OpType(w.Type), Collection: w.Collection, Rkey: w.Rkey}
		if ops[i].Type == OpTypeDelete {
			continue
		}
		prepared, err := s.repoman.prepareRecord(recordInput{
			collection: w.Collection, rkey: w.Rkey, raw: w.Value, record: records[i],
			validate: req.Validate, path: fmt.Sprintf(".writes[%d].record", i),
		})
		if err != nil {
			return recordWriteError(e, logger, err)
		}
		ops[i].Rkey, ops[i].prepared = &prepared.rkey, prepared
	}

	swapCommit, err := parseRepoSwap(req.SwapCommit, false)
	if err != nil {
		return helpers.InputError(e, nil)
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
