package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Azure/go-autorest/autorest/to"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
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
	Repo       string                          `json:"repo" validate:"required,atproto-did"`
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
		return helpers.ServerError(e, nil)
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
		ops = append(ops, Op{
			Type:       OpType(item.Type),
			Collection: item.Collection,
			Rkey:       item.Rkey,
			Record:     item.Value,
		})
	}

	// Refuse a malformed batch (empty, too large, unknown action, bad
	// $type) before the scope check, so even a client with no repo scope
	// gets a 400 and never a commit.
	if err := checkWriteKeys(ops); err != nil {
		return writeInputError(e, err)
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
		var blobErr blobRefError
		if errors.As(err, &blobErr) {
			return e.JSON(400, map[string]string{"error": blobErr.name, "message": blobErr.msg})
		}
		var scopeErr repoScopeError
		if errors.As(err, &scopeErr) {
			return helpers.InsufficientScopeError(e, scopeErr.Error())
		}
		var downErr errAccountTakenDown
		if errors.As(err, &downErr) {
			return helpers.InputError(e, to.StringPtr("AccountTakedown"))
		}
		if errors.Is(err, errRepoGone) {
			return repoGoneError(e)
		}
		if errors.Is(err, errInvalidCollection) {
			return writeInputError(e, err)
		}
		if errors.Is(err, errInvalidWrite) {
			return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": err.Error()})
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

// writeInputError answers a refused write with 400 InvalidRequest and the
// error's client message, if it has one.
func writeInputError(e echo.Context, err error) error {
	if msg := writeErrorMessage(err); msg != nil {
		return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": *msg})
	}
	return helpers.InputError(e, nil)
}
