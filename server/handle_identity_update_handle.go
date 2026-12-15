package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/bluesky-social/gttp"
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
// submitPlcOperation and ATProto consumers expect the primary handle), replaces
// the single primary handle slot (preferring oldHandle, then an already-present
// newHandle, then the first at:// entry), deduplicates newHandle, and preserves
// all other aliases (including unrelated secondary at:// entries) in order.
func updateHandleAlsoKnownAs(existing []string, oldHandle, newHandle string) []string {
	newEntry := "at://" + newHandle
	oldEntry := ""
	if oldHandle != "" {
		oldEntry = "at://" + oldHandle
	}

	replaceIdx := -1
	if oldEntry != "" {
		replaceIdx = slices.IndexFunc(existing, func(aka string) bool {
			return strings.EqualFold(aka, oldEntry)
		})
	}
	if replaceIdx < 0 {
		replaceIdx = slices.IndexFunc(existing, func(aka string) bool {
			return strings.EqualFold(aka, newEntry)
		})
	}
	if replaceIdx < 0 {
		replaceIdx = slices.IndexFunc(existing, func(aka string) bool {
			return strings.HasPrefix(aka, "at://")
		})
	}

	updated := make([]string, 0, len(existing)+1)
	updated = append(updated, newEntry)
	for i, aka := range existing {
		if i == replaceIdx || strings.EqualFold(aka, newEntry) {
			continue
		}
		updated = append(updated, aka)
	}
	return updated
}

// didDocHandle extracts and normalizes the first syntactically valid at://
// handle from a DID document's alsoKnownAs list, matching the ATProto DID spec
// and indigo's Identity.DeclaredHandle.
func didDocHandle(doc *identity.DidDoc) string {
	if doc == nil {
		return ""
	}
	for _, aka := range doc.AlsoKnownAs {
		raw, ok := strings.CutPrefix(aka, "at://")
		if !ok || raw == "" {
			continue
		}
		parsed, err := syntax.ParseHandle(raw)
		if err != nil {
			continue
		}
		return parsed.Normalize().String()
	}
	return ""
}

// validAtprotoDidDoc checks that a live non-PLC DID document identifies did,
// declares wantHandle as its primary handle, and includes a parseable #atproto
// signing key and valid #atproto_pds service endpoint (matching the reference
// PDS's resolveAtprotoData check).
func validAtprotoDidDoc(doc *identity.DidDoc, did, wantHandle string) bool {
	if doc == nil || doc.Id != did || didDocHandle(doc) != wantHandle {
		return false
	}

	hasSigningKey := false
	for _, method := range doc.VerificationMethods {
		if method.Id != "#atproto" && method.Id != did+"#atproto" {
			continue
		}
		_, err := atcrypto.ParsePublicMultibase(method.PublicKeyMultibase)
		hasSigningKey = err == nil
		break
	}
	if !hasSigningKey {
		return false
	}

	for _, svc := range doc.Service {
		if svc.Id != "#atproto_pds" && svc.Id != did+"#atproto_pds" {
			continue
		}
		if svc.Type != "AtprotoPersonalDataServer" {
			return false
		}
		u, err := url.Parse(svc.ServiceEndpoint)
		return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
	}
	return false
}

// isDidDocMisconfiguredError distinguishes permanent DID-document problems
// (4xx responses, malformed JSON, SSRF/size rejections) from transient network
// or upstream 5xx fetch failures.
func isDidDocMisconfiguredError(err error) bool {
	var statusErr *identity.FetchStatusError
	if errors.As(err, &statusErr) {
		return statusErr.StatusCode >= 400 && statusErr.StatusCode < 500
	}
	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &syntaxErr) || errors.As(err, &typeErr) {
		return true
	}
	return errors.Is(err, gttp.ErrBlockedByIPPolicy) || errors.Is(err, gttp.ErrResponseTooLarge)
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

	// Serialize handle updates with other mutations for this DID (such as
	// concurrent updates or account deletion) and reload the current row so
	// PLC, DB, cache eviction, and event publication stay consistent.
	unlock := s.lockRepoWrite(repo.Repo.Did)
	defer unlock()

	current, err := s.getRepoActorByDid(ctx, repo.Repo.Did)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "Account not found"})
		}
		logger.Error("error reloading account for handle update", "error", err)
		return helpers.ServerError(e, nil)
	}
	repo = current

	actor, err := s.getActorByHandle(ctx, req.Handle)
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		logger.Error("error looking up handle in db", "error", err)
		return helpers.ServerError(e, nil)
	}
	if err == nil && actor.Did != repo.Repo.Did {
		return helpers.InputError(e, to.StringPtr("HandleNotAvailable"))
	}

	plcUpdated := false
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
			plcUpdated = true
		}
	} else {
		doc, err := s.passport.FetchDocLive(ctx, repo.Repo.Did)
		if err != nil {
			if isDidDocMisconfiguredError(err) {
				logger.Warn("did doc misconfigured for handle update", "did", repo.Repo.Did, "error", err)
				return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "DID is not properly configured for handle"})
			}
			logger.Error("error fetching did doc for handle update", "did", repo.Repo.Did, "error", err)
			return helpers.ServerError(e, nil)
		}
		if !validAtprotoDidDoc(doc, repo.Repo.Did, req.Handle) {
			return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "DID is not properly configured for handle"})
		}
	}

	dbCtx := ctx
	if plcUpdated {
		dbCtx = context.WithoutCancel(ctx)
	}

	res := s.db.Exec(dbCtx, "UPDATE actors SET handle = ? WHERE did = ?", nil, req.Handle, repo.Repo.Did)
	if res.Error != nil {
		if plcUpdated && s.passport != nil {
			if err := s.passport.BustDoc(context.TODO(), repo.Repo.Did); err != nil {
				logger.Warn("error busting did doc after db failure", "error", err)
			}
		}
		if other, lookupErr := s.getActorByHandle(dbCtx, req.Handle); lookupErr == nil && other.Did != repo.Repo.Did {
			return helpers.InputError(e, to.StringPtr("HandleNotAvailable"))
		}
		logger.Error("error updating handle in db", "error", res.Error)
		return helpers.ServerError(e, nil)
	}
	if res.RowsAffected != 1 {
		if plcUpdated && s.passport != nil {
			if err := s.passport.BustDoc(context.TODO(), repo.Repo.Did); err != nil {
				logger.Warn("error busting did doc after unexpected row count", "error", err)
			}
		}
		logger.Error("unexpected rows affected updating handle", "did", repo.Repo.Did, "rows", res.RowsAffected)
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
