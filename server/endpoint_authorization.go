package server

import (
	"mime"
	"net/url"
	"strings"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/scopes"
	"github.com/labstack/echo/v4"
)

// credentialKind is set only after credential verification.
type credentialKind uint8

const (
	credentialLegacyAccess credentialKind = iota + 1
	credentialLegacyRefresh
	credentialOAuth
	credentialService
	// credentialAppPassword is an access token from signing in with an app
	// password. It is not full access, so it has to be let in where it may go.
	credentialAppPassword
)

// isPasswordSession reports whether a request's credential is an access token
// from signing in with a password, the account's or an app's. Those carry no
// permissions of the kind OAuth tokens do.
func isPasswordSession(e echo.Context) bool {
	kind := e.Get("credentialKind")
	return kind == credentialLegacyAccess || kind == credentialAppPassword
}

// oauthRefusals says why methods that no OAuth scope opens are refused. The
// reference sends the user to its account pages for the email address and for
// reactivation; the ones here can do neither, so these say what can.
var oauthRefusals = map[string]string{
	"com.atproto.server.requestEmailUpdate":   "Updating the email address is not available with OAuth credentials. Sign in with your password to change it.",
	"com.atproto.server.updateEmail":          "Updating the email address is not available with OAuth credentials. Sign in with your password to change it.",
	"com.atproto.server.requestAccountDelete": "OAuth credentials are not supported for this endpoint",
	"com.atproto.server.activateAccount":      "Account reactivation is not available with OAuth credentials. Sign in with your password to reactivate.",
}

// authorizeEndpoint applies endpoint policy after authentication, before handler execution.
func (s *Server) authorizeEndpoint(e echo.Context, next echo.HandlerFunc) error {
	kind, ok := e.Get("credentialKind").(credentialKind)
	if !ok {
		return helpers.InvalidTokenError(e)
	}
	if kind == credentialOAuth {
		if _, ok := e.Get("scopes").([]string); !ok {
			return helpers.InvalidTokenError(e)
		}
	}
	nsid := strings.TrimPrefix(e.Request().URL.Path, "/xrpc/")
	// An agent's account can't change its own identity, however it signed
	// in: its operator holds that (https://ident.link/#protecting-from-alterations).
	if strings.HasPrefix(nsid, "com.atproto.identity.") {
		if ra, ok := e.Get("repo").(*models.RepoActor); ok && isAgentRepo(&ra.Repo) {
			return e.JSON(403, map[string]string{"error": "Forbidden", "message": "agent accounts can't change their identity"})
		}
	}
	// Nor its email: an agent has a placeholder address and signs in with
	// OAuth, and a real mailbox would open password reset to it.
	if nsid == "com.atproto.server.requestEmailUpdate" || nsid == "com.atproto.server.updateEmail" {
		if ra, ok := e.Get("repo").(*models.RepoActor); ok && isAgentRepo(&ra.Repo) {
			return e.JSON(403, map[string]string{"error": "Forbidden", "message": "agent accounts can't change their email"})
		}
	}
	required := ""
	switch nsid {
	case "com.atproto.server.requestEmailUpdate", "com.atproto.server.updateEmail",
		"com.atproto.server.requestAccountDelete", "com.atproto.server.activateAccount":
		if kind == credentialOAuth {
			return e.JSON(403, map[string]string{"error": "Forbidden", "message": oauthRefusals[nsid]})
		}
		if kind != credentialLegacyAccess {
			return e.JSON(403, map[string]string{"error": "Forbidden", "message": "This endpoint requires a legacy access session"})
		}
	case "com.atproto.server.deactivateAccount":
		required = "account:status?action=manage"
	case "com.atproto.identity.updateHandle":
		required = "identity:handle"
	case "com.atproto.identity.requestPlcOperationSignature", "com.atproto.identity.signPlcOperation", "com.atproto.identity.submitPlcOperation":
		required = "identity:*"
	case "com.atproto.repo.importRepo":
		required = "account:repo?action=manage"
	case "com.atproto.server.confirmEmail", "com.atproto.server.requestEmailConfirmation":
		required = "account:email?action=manage"
	case "com.atproto.repo.uploadBlob":
		if kind == credentialService || isPasswordSession(e) {
			return next(e)
		}
		contentType := e.Request().Header.Get("Content-Type")
		if contentType == "" && kind == credentialOAuth {
			// The scope is for a type, so the type is checked first.
			_, err := xrpc.CheckEncoding(e.Request(), "*/*")
			return xrpc.Write(e, err)
		}
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		mediaType, _, err := mime.ParseMediaType(contentType)
		if err != nil || strings.Count(mediaType, "/") != 1 || strings.Contains(mediaType, "*") {
			return helpers.InputError(e, nil)
		}
		required = "blob:" + strings.ToLower(mediaType)
	case "app.bsky.actor.getPreferences", "app.bsky.actor.putPreferences":
		// Local preferences belong to the configured AppView, not the proxy audience.
		aud := s.config.FallbackProxy
		selected := e.Request().Header.Get("atproto-proxy")
		if nsid == "app.bsky.actor.getPreferences" && selected != "" {
			aud = selected // the handler proxies to it unless it is the configured one
		}
		if (!isPasswordSession(e) && kind != credentialOAuth) ||
			(selected != "" && selected != aud) || !s.hasRPCScope(e, aud, nsid) {
			return helpers.InsufficientScopeError(e, "rpc:"+nsid+"?aud="+url.QueryEscape(aud))
		}
	}
	if required != "" && !s.hasEndpointScope(e, required) {
		return helpers.InsufficientScopeError(e, required)
	}
	return next(e)
}

func (s *Server) hasEndpointScope(e echo.Context, required string) bool {
	if isPasswordSession(e) {
		return true
	}
	if e.Get("credentialKind") != credentialOAuth {
		return false
	}
	granted, ok := e.Get("scopes").([]string)
	if !ok {
		return false
	}
	want, err := scopes.Parse(required)
	if err != nil {
		return false
	}
	for _, token := range granted {
		scope, err := scopes.Parse(token)
		if err != nil {
			continue
		}
		switch want.Resource {
		case scopes.ResourceAccount:
			if scope.AllowsAccount(want.Attr, want.Action) ||
				(token == "transition:email" && want.Attr == "email" && want.Action == "read") {
				return true
			}
		case scopes.ResourceIdentity:
			if scope.AllowsIdentity(want.Attr) {
				return true
			}
		case scopes.ResourceBlob:
			if token == "transition:generic" || scope.AllowsBlob(want.Accept[0]) {
				return true
			}
		}
	}
	return false
}
