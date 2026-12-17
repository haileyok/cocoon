package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/plc"
	"github.com/jcalabro/atmos"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/jcalabro/gt"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

type ComAtprotoIdentityUpdateHandleRequest struct {
	Handle string `json:"handle" validate:"atproto-handle"`
}

// updateHandleAlsoKnownAs places at://<newHandle> first in alsoKnownAs (where
// submitPlcOperation and ATProto consumers expect the primary handle), removes
// all case-insensitive occurrences of oldHandle and newHandle (falling back to
// replacing only the first at:// entry when neither is present), and preserves
// all other aliases (including unrelated secondary at:// entries) in order.
func updateHandleAlsoKnownAs(existing []string, oldHandle, newHandle string) []string {
	newEntry := "at://" + newHandle
	oldEntry := ""
	if oldHandle != "" {
		oldEntry = "at://" + oldHandle
	}

	hasOld := oldEntry != "" && slices.ContainsFunc(existing, func(aka string) bool {
		return strings.EqualFold(aka, oldEntry)
	})
	hasNew := slices.ContainsFunc(existing, func(aka string) bool {
		return strings.EqualFold(aka, newEntry)
	})
	fallbackIdx := -1
	if !hasOld && !hasNew {
		fallbackIdx = slices.IndexFunc(existing, func(aka string) bool {
			return strings.HasPrefix(aka, "at://")
		})
	}

	updated := make([]string, 0, len(existing)+1)
	updated = append(updated, newEntry)
	for i, aka := range existing {
		if strings.EqualFold(aka, newEntry) {
			continue
		}
		if hasOld && strings.EqualFold(aka, oldEntry) {
			continue
		}
		if i == fallbackIdx {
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
		parsed, err := atmos.ParseHandle(raw)
		if err != nil {
			continue
		}
		return parsed.Normalize().String()
	}
	return ""
}

// validPDSEndpointURL checks that raw is an http(s) URL with a valid hostname
// (or IP literal), optional valid port (1-65535), and no userinfo.
func validPDSEndpointURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil {
		return false
	}
	if strings.HasSuffix(u.Host, ":") {
		return false
	}
	host := u.Hostname()
	if host == "" {
		return false
	}
	if port := u.Port(); port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return false
		}
	}
	if net.ParseIP(host) != nil || strings.EqualFold(host, "localhost") {
		return true
	}
	_, err = atmos.ParseHandle(host)
	return err == nil
}

// validAtprotoDidDoc checks that a live non-PLC DID document identifies did,
// declares wantHandle as its primary handle, and includes a parseable #atproto
// signing key controlled by did (supporting Multikey and legacy ATProto key
// types) plus a valid #atproto_pds service endpoint.
func validAtprotoDidDoc(doc *identity.DidDoc, did, wantHandle string) bool {
	if doc == nil || doc.Id != did || didDocHandle(doc) != wantHandle {
		return false
	}

	if _, err := atmos.ParseDID(did); err != nil {
		return false
	}
	methods := make([]identity.DidDocVerificationMethod, 0, len(doc.VerificationMethods))
	for _, method := range doc.VerificationMethods {
		if method.Id != "#atproto" && method.Id != did+"#atproto" {
			continue
		}
		methods = append(methods, method)
	}
	if _, err := identity.AtprotoSigningKey(did, methods); err != nil {
		return false
	}

	for _, svc := range doc.Service {
		if svc.Id != "#atproto_pds" && svc.Id != did+"#atproto_pds" {
			continue
		}
		return svc.Type == "AtprotoPersonalDataServer" && validPDSEndpointURL(svc.ServiceEndpoint)
	}
	return false
}

// isDidDocMisconfiguredError distinguishes permanent DID-document problems
// (permanent 4xx responses, malformed JSON, SSRF/redirect/size policy
// rejections) from transient network, DNS, timeout, or upstream 5xx/rate-limit
// fetch failures.
func isDidDocMisconfiguredError(err error) bool {
	var statusErr *identity.FetchStatusError
	if errors.As(err, &statusErr) {
		return identity.IsPermanentClientHTTPStatus(statusErr.StatusCode)
	}
	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	var idErr *identity.DidDocIdMismatchError
	if errors.As(err, &syntaxErr) || errors.As(err, &typeErr) || errors.As(err, &idErr) {
		return true
	}
	return identity.IsPermanentFetchPolicyError(err)
}

// lockHandleUpdate serializes handle updates for one account. It is separate
// from the account write lock because a handle update waits on the network.
func (s *Server) lockHandleUpdate(did string) func() {
	value, _ := s.handleUpdateLocks.LoadOrStore(did, &sync.Mutex{})
	mu := value.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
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

	handle, err := s.normalizeAndValidateHandle(ctx, req.Handle, repo.Repo.Did, repo.Handle)
	if err != nil {
		return xrpc.Write(e, err)
	}
	req.Handle = handle

	// One handle update per account at a time, so PLC, DB, cache eviction and
	// event publication stay consistent. This lock spans the PLC and DID
	// document requests. The account write lock is taken only for the database
	// update below, so the account's other writes don't wait on the network.
	unlockHandle := s.lockHandleUpdate(repo.Repo.Did)
	defer unlockHandle()

	current, err := s.getRepoActorByDid(ctx, repo.Repo.Did)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "Account not found"})
		}
		logger.Error("error reloading account for handle update", "error", err)
		return helpers.ServerError(e, nil)
	}
	if current.Repo.TakenDown() {
		return helpers.InputError(e, to.StringPtr("AccountTakedown"))
	}
	if current.SessionVersion != repo.SessionVersion {
		return helpers.InvalidTokenError(e)
	}
	repo = current

	// Two accounts that want the same handle, or a signup and an update, must
	// not both put it in PLC: the one that then loses the handle here would
	// have to put its old one back.
	unlockClaim, err := s.handleLocks.lock(ctx, req.Handle)
	if err != nil {
		return helpers.ServerError(e, nil)
	}
	defer unlockClaim()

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

			k, err := atcrypto.ParsePrivateK256(repo.SigningKey)
			if err != nil {
				logger.Error("error parsing signing key", "error", err)
				return helpers.ServerError(e, nil)
			}

			if err := s.plcClient.SignOp(k, &op); err != nil {
				logger.Error("error signing plc operation", "error", err)
				return helpers.ServerError(e, nil)
			}

			// PLC may act on this whether or not the client waits for it, so
			// from here on the client going away changes nothing.
			ctx = context.WithoutCancel(ctx)
			sendCtx, cancel := context.WithTimeout(ctx, plcSendTimeout)
			defer cancel()
			if err := s.plcClient.SendOperation(sendCtx, repo.Repo.Did, &op); err != nil {
				logger.Error("error sending plc operation", "error", err)
				return helpers.ServerError(e, nil)
			}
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

	err = s.storeHandle(ctx, repo.Repo.Did, req.Handle)
	if s.passport != nil {
		if err := s.passport.BustDoc(context.TODO(), repo.Repo.Did); err != nil {
			logger.Warn("error busting did doc", "error", err)
		}
	}
	switch {
	case errors.Is(err, errHandleAccountTakenDown):
		return helpers.InputError(e, to.StringPtr("AccountTakedown"))
	case errors.Is(err, errHandleTaken):
		return helpers.InputError(e, to.StringPtr("HandleNotAvailable"))
	case err != nil:
		logger.Error("error updating handle in db", "error", err)
		return helpers.ServerError(e, nil)
	}

	if s.passport != nil {
		if err := s.passport.BustDid(context.TODO(), repo.Handle); err != nil {
			logger.Warn("error busting old handle", "error", err)
		}
		if req.Handle != repo.Handle {
			if err := s.passport.BustDid(context.TODO(), req.Handle); err != nil {
				logger.Warn("error busting new handle", "error", err)
			}
		}
	}
	return nil
}

var (
	errHandleTaken            = errors.New("another account has this handle")
	errHandleAccountTakenDown = errors.New("the account is taken down")
)

// storeHandle gives an account its new handle and announces it, in one
// transaction. If it fails after PLC has the new handle, updating to the same
// handle again finishes the job, as in the reference.
func (s *Server) storeHandle(ctx context.Context, did, handle string) error {
	// A takedown or deletion can land while the caller waits on the network.
	unlock := s.lockRepoWrite(did)
	defer unlock()
	err := s.evtpersister.persistEvents(ctx, func(tx *db.DB) ([]*firehose.Event, error) {
		var repo models.Repo
		if err := tx.Raw(ctx, "SELECT * FROM repos WHERE did = ?", nil, did).Scan(&repo).Error; err != nil {
			return nil, err
		}
		if repo.TakenDown() {
			return nil, errHandleAccountTakenDown
		}
		res := tx.Exec(ctx, "UPDATE actors SET handle = ? WHERE did = ?", nil, handle, did)
		if res.Error != nil {
			return nil, res.Error
		}
		if res.RowsAffected != 1 {
			return nil, fmt.Errorf("%d rows to update for %s", res.RowsAffected, did)
		}
		return []*firehose.Event{{RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{
			DID: did, Handle: gt.Some(handle), Time: httpclient.FormatISO8601(time.Now()),
		}}}, nil
	})
	if err == nil || errors.Is(err, errHandleAccountTakenDown) {
		return err
	}
	// The unique index says only that the statement failed, and a COMMIT can
	// take effect and still report an error.
	lookupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if owner, lookupErr := s.getActorByHandle(lookupCtx, handle); lookupErr == nil && owner.Did != did {
		return errHandleTaken
	}
	return err
}
