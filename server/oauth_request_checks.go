package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/untrusted"
	"github.com/haileyok/cocoon/metrics"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/dpop"
	"github.com/haileyok/cocoon/oauth/oautherr"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/labstack/echo/v4"
)

// setOauthResponseHeaders sets the headers the reference puts on every PAR,
// token and revocation response, errors included (create-oauth-middleware.ts
// oauthHandler). A client that gets a nonce with each response seldom needs
// to be refused for lack of one.
func (s *Server) setOauthResponseHeaders(e echo.Context) {
	h := e.Response().Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
	h.Set("DPoP-Nonce", s.oauthProvider.NextNonce())
	h.Set("Access-Control-Expose-Headers", "DPoP-Nonce") // not Add: BaseMiddleware may have
}

// oauthError answers a PAR, token or revocation request that failed with err,
// and logs it. Only an *oautherr.Error says anything about itself to the client.
func oauthError(e echo.Context, logger *slog.Logger, msg string, err error) error {
	var oe *oautherr.Error
	cause := untrusted.ShortText(fmt.Sprint(err), 1000) // it can repeat what the client sent
	if errors.As(err, &oe) {
		logger.Warn(msg, "error", cause)
		return oautherr.Respond(e, err)
	}
	logger.Error(msg, "error", cause)
	if errors.Is(e.Request().Context().Err(), context.Canceled) {
		// The client left: not our failure. ServerError answers 499.
		return helpers.ServerError(e, nil)
	}
	return oautherr.Respond(e, err)
}

// replayCacheRetryAfter is the Retry-After given when a replay cache is full.
// Entries live two to three minutes, so two minutes is a reasonable first retry.
const replayCacheRetryAfter = "120"

// replayCacheFull answers a request refused because a replay cache is full:
// a temporary, server-side condition, not a client error.
func replayCacheFull(e echo.Context) error {
	e.Response().Header().Set("Retry-After", replayCacheRetryAfter)
	return e.JSON(503, map[string]string{
		"error":             "temporarily_unavailable",
		"error_description": "The server is busy, try again later",
	})
}

// replayRecordError answers a request whose DPoP proof or client assertion
// could not be recorded. It returns nil if err is nil.
func replayRecordError(e echo.Context, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, dpop.ErrReplayCacheFull):
		return replayCacheFull(e)
	case errors.Is(err, dpop.ErrProofReplayed), errors.Is(err, dpop.ErrUseDpopNonce):
		return oautherr.Respond(e, err)
	default:
		// As the reference: a reused client assertion jti is invalid_grant.
		return e.JSON(400, map[string]string{"error": "invalid_grant", "error_description": err.Error()})
	}
}

// recordParCredentials records the DPoP proof and client assertion of a
// pushed authorization request that passed every check, against the
// client's share of the PAR pools. It returns a non-nil response error if
// the request must be refused: when a jti is already recorded.
//
// The PAR pools fail open. client_ids cost nothing to vary, so anyone can
// fill them, and refusing would block every new sign-in. A PAR proof cannot
// be reused elsewhere (htu pins the path), and replaying a pushed request
// grants nothing without the DPoP key and the user's consent. So when a pool
// or quota is full the request proceeds unrecorded, as with the reference,
// which has no cap; it is counted.
func (s *Server) recordParCredentials(e echo.Context, proof *dpop.Proof, clientID string, auth *provider.ClientAuth) (handled bool, err error) {
	failOpen := func(kind string, err error) error {
		if errors.Is(err, dpop.ErrReplayCacheFull) {
			metrics.OauthReplayUnrecorded.WithLabelValues(kind).Inc()
			return nil
		}
		return err
	}
	if proof != nil {
		if err := failOpen("par_dpop", s.oauthProvider.DpopManager.ConsumeParProof(proof, clientID)); err != nil {
			return true, replayRecordError(e, err)
		}
	}
	if err := failOpen("par_assertion", s.oauthProvider.ConsumeParAssertion(clientID, auth)); err != nil {
		return true, replayRecordError(e, err)
	}
	return false, nil
}

// recordTokenCredentials records the DPoP proof (against the account's
// share) and client assertion (against the client's share) of a token
// request whose code or refresh token has been validated, before anything
// is issued.
func (s *Server) recordTokenCredentials(e echo.Context, proof *dpop.Proof, sub, clientID string, auth *provider.ClientAuth) (handled bool, err error) {
	if proof != nil {
		if err := s.oauthProvider.DpopManager.ConsumeTokenProof(proof, sub); err != nil {
			return true, replayRecordError(e, err)
		}
	}
	if err := s.oauthProvider.ConsumeTokenAssertion(clientID, auth); err != nil {
		return true, replayRecordError(e, err)
	}
	s.oauthProvider.ClientManager.InUse(clientID, sub)
	return false, nil
}

// proofMemory returns how much memory used DPoP proofs may take, given what there is
// room for at the start.
func proofMemory(room int64, err error) int {
	if err != nil {
		return constants.ProofMemoryDefault
	}
	// -1 only asks for GOMEMLIMIT.
	room = min(room, debug.SetMemoryLimit(-1))
	return int(min(max(room/16, constants.ProofMemoryMin), constants.ProofMemoryMax))
}
