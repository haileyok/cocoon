package server

import (
	"slices"
	"strings"

	"github.com/haileyok/cocoon/oauth/provider"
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
