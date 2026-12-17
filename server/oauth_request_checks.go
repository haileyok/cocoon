package server

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/metrics"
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
	h.Add("Access-Control-Expose-Headers", "DPoP-Nonce")
}

// oauthError answers a PAR, token or revocation request that failed with err,
// and logs it. Only an *oautherr.Error says anything about itself to the client.
func oauthError(e echo.Context, logger *slog.Logger, msg string, err error) error {
	var oe *oautherr.Error
	if errors.As(err, &oe) {
		logger.Warn(msg, "error", err)
		return oautherr.Respond(e, err)
	}
	logger.Error(msg, "error", err)
	if errors.Is(e.Request().Context().Err(), context.Canceled) {
		// The client left: not our failure. ServerError answers 499.
		return helpers.ServerError(e, nil)
	}
	return oautherr.Respond(e, err)
}

// checkAtprotoAuthorizationRequest applies the reference's atproto checks on
// an authorization request (request-manager.ts validate()): only the "code"
// response_type, the "atproto" scope is required, and OpenID Connect is
// refused. It returns the OAuth error code and description, or "" if the
// request passes. Pushed authorization requests are the only way requests are
// created, so this runs at PAR.
func checkAtprotoAuthorizationRequest(req provider.ParRequest) (string, string) {
	if req.ResponseType != "code" {
		return "invalid_request", `atproto only supports the "code" response_type`
	}
	requested := strings.Fields(req.Scope)
	if !slices.Contains(requested, "atproto") {
		return "invalid_scope", `The "atproto" scope is required`
	}
	if slices.Contains(requested, "openid") {
		return "invalid_scope", "OpenID Connect is not compatible with atproto"
	}
	return "", ""
}

// replayCacheRetryAfter is the Retry-After given when a replay cache is full.
// Entries live a little over three minutes, or six for clients whose clock is
// fast (DpopReplayTTL), so two minutes is a reasonable first retry.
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
	case errors.Is(err, dpop.ErrProofReplayed):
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
// which has no cap; it is logged and counted.
func (s *Server) recordParCredentials(e echo.Context, proof *dpop.Proof, clientID string, auth *provider.ClientAuth) (handled bool, err error) {
	failOpen := func(kind string, err error) error {
		if errors.Is(err, dpop.ErrReplayCacheFull) {
			metrics.OauthReplayUnrecorded.WithLabelValues(kind).Inc()
			s.logger.Warn("replay pool full, accepting PAR credential unrecorded", "kind", kind, "client_id", clientID)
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
	return false, nil
}
