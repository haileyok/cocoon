package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/bluesky-social/gttp"
	atproto_identity "github.com/bluesky-social/indigo/atproto/identity"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/httpclient"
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
// types via indigo) plus a valid #atproto_pds service endpoint.
func validAtprotoDidDoc(doc *identity.DidDoc, did, wantHandle string) bool {
	if doc == nil || doc.Id != did || didDocHandle(doc) != wantHandle {
		return false
	}

	// indigo identity structs take an indigo DID until the identity step.
	parsedDID, err := syntax.ParseDID(did)
	if err != nil {
		return false
	}
	methods := make([]atproto_identity.DocVerificationMethod, 0, len(doc.VerificationMethods))
	for _, method := range doc.VerificationMethods {
		if method.Id != "#atproto" && method.Id != did+"#atproto" {
			continue
		}
		methods = append(methods, atproto_identity.DocVerificationMethod{
			ID:                 method.Id,
			Type:               method.Type,
			Controller:         method.Controller,
			PublicKeyMultibase: method.PublicKeyMultibase,
		})
	}
	parsedID := atproto_identity.ParseIdentity(&atproto_identity.DIDDocument{
		DID:                parsedDID,
		VerificationMethod: methods,
	})
	if _, err := parsedID.PublicKey(); err != nil {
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

// hasTimeoutError reports whether err wraps a timeout net.Error, unwrapping
// *url.Error first so its own non-recursive Timeout() method does not shadow a
// timeout buried inside a multi-error wrapper like gttp's.
func hasTimeoutError(err error) bool {
	for err != nil {
		var urlErr *url.Error
		if !errors.As(err, &urlErr) {
			break
		}
		if urlErr.Timeout() {
			return true
		}
		err = urlErr.Err
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// isDidDocMisconfiguredError distinguishes permanent DID-document problems
// (4xx responses other than 408/429, malformed JSON, SSRF/redirect/size policy
// rejections) from transient network, DNS, timeout, or upstream 5xx/rate-limit
// fetch failures.
func isDidDocMisconfiguredError(err error) bool {
	var statusErr *identity.FetchStatusError
	if errors.As(err, &statusErr) {
		return statusErr.StatusCode >= 400 && statusErr.StatusCode < 500 &&
			statusErr.StatusCode != http.StatusRequestTimeout &&
			statusErr.StatusCode != http.StatusTooManyRequests
	}
	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &syntaxErr) || errors.As(err, &typeErr) {
		return true
	}
	if errors.Is(err, gttp.ErrBlockedByIPPolicy) {
		// gttp wraps all DNS lookup errors in ErrBlockedByIPPolicy. Keep
		// cancellations, timeouts, and non-NXDOMAIN DNS failures as 500s so
		// transient resolver outages stay retryable.
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return false
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) {
			return dnsErr.IsNotFound
		}
		if hasTimeoutError(err) {
			return false
		}
		return true
	}
	return errors.Is(err, gttp.ErrResponseTooLarge) ||
		errors.Is(err, gttp.ErrDecompressionBomb) ||
		errors.Is(err, gttp.ErrRedirectLoop) ||
		errors.Is(err, gttp.ErrTooManyRedirects) ||
		errors.Is(err, gttp.ErrSchemeDowngrade)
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

	handle, herr := s.normalizeAndValidateHandle(ctx, req.Handle, repo.Repo.Did)
	if herr != nil {
		return herr.respond(e)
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

			k, err := atcrypto.ParsePrivateK256(repo.SigningKey)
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

	// A takedown or deletion can land while the requests above are in flight.
	// Deletion leaves no row to update, which is reported below.
	var takenDown bool
	res := func() *gorm.DB {
		unlock := s.lockRepoWrite(repo.Repo.Did)
		defer unlock()
		if latest, err := s.getRepoActorByDid(dbCtx, repo.Repo.Did); err == nil && latest.Repo.TakenDown() {
			takenDown = true
			return nil
		}
		return s.db.Exec(dbCtx, "UPDATE actors SET handle = ? WHERE did = ?", nil, req.Handle, repo.Repo.Did)
	}()
	if takenDown {
		if plcUpdated && s.passport != nil {
			if err := s.passport.BustDoc(context.TODO(), repo.Repo.Did); err != nil {
				logger.Warn("error busting did doc after takedown", "error", err)
			}
		}
		return helpers.InputError(e, to.StringPtr("AccountTakedown"))
	}
	if res.Error != nil {
		if plcUpdated && s.passport != nil {
			if err := s.passport.BustDoc(context.TODO(), repo.Repo.Did); err != nil {
				logger.Warn("error busting did doc after db failure", "error", err)
			}
		}
		if other, lookupErr := s.getActorByHandle(dbCtx, req.Handle); lookupErr == nil && other.Did != repo.Repo.Did {
			// Two DIDs racing for the same handle take separate per-DID locks,
			// so the loser may have already posted a PLC op before hitting the
			// unique index; its doc cache is busted above and it may need to
			// reassert its previous handle.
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
		s.evtman.AddEvent(context.TODO(), &firehose.Event{
			RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{
				DID:    repo.Repo.Did,
				Handle: gt.Some(req.Handle),
				Seq:    time.Now().UnixMicro(), // TODO: no
				Time:   time.Now().Format(httpclient.ISO8601),
			},
		})
	}

	return nil
}
