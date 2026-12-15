package server

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/bluesky-social/indigo/api/atproto"
	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/bluesky-social/indigo/events"
	"github.com/bluesky-social/indigo/util"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/plc"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

type ComAtprotoIdentityUpdateHandleRequest struct {
	Handle string `json:"handle" validate:"atproto-handle"`
}

// updateHandleAlsoKnownAs places at://<newHandle> first in alsoKnownAs (where
// submitPlcOperation and ATProto consumers expect the primary handle), removes
// the previous handle entry and any duplicate of the new one, and preserves
// all other aliases in order.
func updateHandleAlsoKnownAs(existing []string, oldHandle, newHandle string) []string {
	newEntry := "at://" + newHandle
	oldEntry := ""
	if oldHandle != "" {
		oldEntry = "at://" + oldHandle
	}
	hasOld := oldEntry != "" && slices.ContainsFunc(existing, func(aka string) bool {
		return strings.EqualFold(aka, oldEntry)
	})

	updated := make([]string, 0, len(existing)+1)
	updated = append(updated, newEntry)
	replacedFirstAt := false
	for _, aka := range existing {
		if strings.EqualFold(aka, newEntry) {
			continue
		}
		if hasOld {
			if strings.EqualFold(aka, oldEntry) {
				continue
			}
		} else if !replacedFirstAt && strings.HasPrefix(aka, "at://") {
			replacedFirstAt = true
			continue
		}
		updated = append(updated, aka)
	}
	return updated
}

// didDocHandle extracts and normalizes the primary at:// handle from a DID
// document's alsoKnownAs list.
func didDocHandle(doc *identity.DidDoc) string {
	if doc == nil {
		return ""
	}
	for _, aka := range doc.AlsoKnownAs {
		raw, ok := strings.CutPrefix(aka, "at://")
		if !ok {
			continue
		}
		parsed, err := syntax.ParseHandle(raw)
		if err != nil {
			return ""
		}
		return parsed.Normalize().String()
	}
	return ""
}

func (s *Server) handleIdentityUpdateHandle(e echo.Context) error {
	logger := s.logger.With("name", "handleIdentityUpdateHandle")

	repo := e.Get("repo").(*models.RepoActor)

	var req ComAtprotoIdentityUpdateHandleRequest
	if err := e.Bind(&req); err != nil {
		logger.Error("error binding", "error", err)
		return helpers.ServerError(e, nil)
	}

	req.Handle = strings.ToLower(req.Handle)

	if err := e.Validate(req); err != nil {
		return helpers.InputError(e, nil)
	}

	ctx := context.WithValue(e.Request().Context(), "skip-cache", true)

	handle, herr := s.normalizeAndValidateHandle(ctx, req.Handle, repo.Repo.Did)
	if herr != nil {
		return herr.respond(e)
	}
	req.Handle = handle

	actor, err := s.getActorByHandle(ctx, req.Handle)
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		logger.Error("error looking up handle in db", "error", err)
		return helpers.ServerError(e, nil)
	}
	if err == nil && actor.Did != repo.Repo.Did {
		return helpers.InputError(e, to.StringPtr("HandleNotAvailable"))
	}

	if strings.HasPrefix(repo.Repo.Did, "did:plc:") {
		lastOp, lastCid, err := s.plcClient.GetLastOp(ctx, repo.Repo.Did)
		if err != nil {
			logger.Error("error fetching last plc operation", "error", err)
			return helpers.ServerError(e, nil)
		}

		if lastOp.Type == "plc_tombstone" {
			return helpers.InputError(e, to.StringPtr("Did is tombstoned"))
		}

		newAka := updateHandleAlsoKnownAs(lastOp.AlsoKnownAs, repo.Handle, req.Handle)
		if !slices.Equal(newAka, lastOp.AlsoKnownAs) {
			op := plc.Operation{
				Type:                "plc_operation",
				VerificationMethods: lastOp.VerificationMethods,
				RotationKeys:        lastOp.RotationKeys,
				AlsoKnownAs:         newAka,
				Services:            lastOp.Services,
				Prev:                &lastCid,
			}

			k, err := atcrypto.ParsePrivateBytesK256(repo.SigningKey)
			if err != nil {
				logger.Error("error parsing signing key", "error", err)
				return helpers.ServerError(e, nil)
			}

			if err := s.plcClient.SignOp(k, &op); err != nil {
				logger.Error("error signing plc operation", "error", err)
				return helpers.ServerError(e, nil)
			}

			if err := s.plcClient.SendOperation(e.Request().Context(), repo.Repo.Did, &op); err != nil {
				logger.Error("error sending plc operation", "error", err)
				return helpers.ServerError(e, nil)
			}
		}
	} else {
		doc, err := s.passport.FetchDoc(ctx, repo.Repo.Did)
		if err != nil {
			logger.Warn("error fetching did doc for handle update", "did", repo.Repo.Did, "error", err)
			return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "DID is not properly configured for handle"})
		}
		if doc.Id != repo.Repo.Did || didDocHandle(doc) != req.Handle {
			return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "DID is not properly configured for handle"})
		}
	}

	if err := s.db.Exec(ctx, "UPDATE actors SET handle = ? WHERE did = ?", nil, req.Handle, repo.Repo.Did).Error; err != nil {
		logger.Error("error updating handle in db", "error", err)
		return helpers.ServerError(e, nil)
	}

	if s.passport != nil {
		if err := s.passport.BustDoc(context.TODO(), repo.Repo.Did); err != nil {
			logger.Warn("error busting did doc", "error", err)
		}
		if err := s.passport.BustDid(context.TODO(), repo.Handle); err != nil {
			logger.Warn("error busting old handle", "error", err)
		}
		if req.Handle != repo.Handle {
			if err := s.passport.BustDid(context.TODO(), req.Handle); err != nil {
				logger.Warn("error busting new handle", "error", err)
			}
		}
	}

	if s.evtman != nil {
		s.evtman.AddEvent(context.TODO(), &events.XRPCStreamEvent{
			RepoIdentity: &atproto.SyncSubscribeRepos_Identity{
				Did:    repo.Repo.Did,
				Handle: to.StringPtr(req.Handle),
				Seq:    time.Now().UnixMicro(), // TODO: no
				Time:   time.Now().Format(util.ISO8601),
			},
		})
	}

	return nil
}
