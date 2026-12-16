package server

import (
	"errors"
	"slices"
	"strings"

	"github.com/haileyok/cocoon/oauth/dpop"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/labstack/echo/v4"
)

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

// replayCacheRetryAfter is the Retry-After given when a replay cache is full:
// entries expire in buckets of a few seconds, so room appears soon.
const replayCacheRetryAfter = "30"

// replayCacheFull answers a request refused because a replay cache is full:
// a temporary, server-side condition, not a client error.
func replayCacheFull(e echo.Context) error {
	e.Response().Header().Set("Retry-After", replayCacheRetryAfter)
	return e.JSON(503, map[string]string{
		"error":             "temporarily_unavailable",
		"error_description": "The server is busy, try again later",
	})
}

// consumeOauthDpopProof records the jti of a DPoP proof that passed
// CheckProof at an OAuth endpoint. On failure it writes the response and
// returns handled; a nil proof is nothing to record.
func (s *Server) consumeOauthDpopProof(e echo.Context, proof *dpop.Proof) (handled bool, err error) {
	if proof == nil {
		return false, nil
	}
	switch err := s.oauthProvider.DpopManager.ConsumeOauthProof(proof); {
	case err == nil:
		return false, nil
	case errors.Is(err, dpop.ErrReplayCacheFull):
		return true, replayCacheFull(e)
	default:
		return true, e.JSON(400, map[string]string{
			"error":             "invalid_dpop_proof",
			"error_description": err.Error(),
		})
	}
}
