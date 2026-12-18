package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/oauth/scopes"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

const (
	getSessionRoute     = "/xrpc/com.atproto.server.getSession"
	refreshSessionRoute = "/xrpc/com.atproto.server.refreshSession"
	deleteSessionRoute  = "/xrpc/com.atproto.server.deleteSession"
)

// authenticateSession authenticates a request by its session token, as the
// reference PDS's AuthVerifier does: refreshSession and deleteSession take a
// refresh token, and every other method an access token whose scope allows it.
func (s *Server) authenticateSession(e echo.Context, next echo.HandlerFunc, token unverifiedToken) error {
	claims, err := s.checkSessionToken(token)
	if errors.Is(err, errNotSessionToken) {
		return xrpc.InvalidToken(e, "Malformed token")
	} else if err != nil {
		return errUnverifiedToken(e)
	}
	return s.withSession(e, next, claims)
}

// withSession is authenticateSession for a token whose signature has been checked.
func (s *Server) withSession(e echo.Context, next echo.HandlerFunc, claims *sessionClaims) error {
	ctx := e.Request().Context()
	e.Set("did", claims.Did)
	e.Set("session", claims)

	signOut := e.Path() == deleteSessionRoute
	if claims.isRefresh() != (signOut || e.Path() == refreshSessionRoute) {
		return errUnverifiedToken(e)
	}
	// Clients may well sign out late, so as in the reference neither an expired
	// token nor a session that is already over is an error there.
	if signOut {
		e.Set("credentialKind", credentialLegacyRefresh)
		return next(e)
	}
	if !time.Now().Before(claims.ExpiresAt) {
		return xrpc.ExpiredToken(e)
	}

	if claims.isRefresh() {
		// The handler checks the session as it exchanges the token.
		repo, err := s.readAccount(ctx, authenticatorByDidQuery, claims.Did)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return xrpc.Write(e, errNoAccountInfo(claims.Did))
		} else if err != nil {
			return xrpc.InternalError(e, fmt.Errorf("looking up session: %w", err))
		}
		e.Set("repo", repo)
		e.Set("credentialKind", credentialLegacyRefresh)
		return next(e)
	}

	kind := credentialLegacyAccess
	switch claims.Scope {
	case accessScope, takendownScope:
	case appPassScope, appPassPrivilegedScope:
		kind = credentialAppPassword
		if needsAccountPassword(e) {
			return xrpc.InvalidToken(e, "Bad token scope")
		}
		if method, ok := xrpcMethod(e); ok && isPrivilegedMethod(method) && claims.Scope != appPassPrivilegedScope {
			return xrpc.InvalidToken(e, "Bad token method")
		}
	default:
		return xrpc.InvalidToken(e, "Bad token scope")
	}

	// A taken-down account signed in with allowTakendown holds a restricted
	// session, accepted only on the methods the reference PDS opens to its
	// com.atproto.takendown scope. Endpoint policy is permissive by default,
	// so the restriction is enforced here, by path, rather than per route.
	takendown := claims.Scope == takendownScope
	if takendown && !takendownSessionAllowed(e) {
		return xrpc.InvalidToken(e, "Bad token scope")
	}

	repo, err := s.sessionAccountFor(e, claims)
	if errors.Is(err, errSessionEnded) {
		return s.refuseEndedSession(e, claims)
	} else if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("looking up session: %w", err))
	}

	e.Set("repo", repo)
	e.Set("credentialKind", kind)
	// On the methods it may reach, a takendown session acts as an access
	// session; getServiceAuth narrows what it may mint.
	e.Set("takendownSession", takendown)
	return next(e)
}

// refuseEndedSession answers a genuine token whose session is over. For a
// client that should mean to refresh, which a live session allows, and to drop
// the session if that fails. ExpiredToken is what makes the official one do so.
//
// A takedown or deletion of the account ends its sessions here. The reference
// PDS leaves the tokens, and its methods refuse them or not, each in its own
// way. So those two get the answer they get there, where it is a refusal.
func (s *Server) refuseEndedSession(e echo.Context, claims *sessionClaims) error {
	repo, err := s.getRepoActorByDid(e.Request().Context(), claims.Did)
	deleted := errors.Is(err, gorm.ErrRecordNotFound)
	if err != nil && !deleted {
		return xrpc.InternalError(e, fmt.Errorf("looking up session: %w", err))
	}
	method := strings.TrimPrefix(e.Path(), "/xrpc/")
	switch {
	case deleted:
		return xrpc.Write(e, deletedAccountError(e, method, claims.Did))
	case !repo.TakenDown():
		return xrpc.Fail(e, http.StatusBadRequest, "ExpiredToken", "Token has been revoked")
	case method == "com.atproto.server.getSession":
		return xrpc.Write(e, errNoAccountInfo(claims.Did))
	case method == "com.atproto.server.activateAccount":
		return xrpc.Fail(e, http.StatusBadRequest, "AccountNotFound", "user not found")
	}
	return accountTakedownError(e)
}

// deletedAccountError is what a method of the reference PDS says to a token
// whose account is gone. Most look the account up first (AuthVerifier's
// findAccount), and the rest fail where they need it. What fails there with a
// server error, as getServiceAuth does, gets the first answer here.
func deletedAccountError(e echo.Context, method, did string) error {
	switch method {
	case "com.atproto.server.getSession", "com.atproto.server.refreshSession":
		return errNoAccountInfo(did)
	case "com.atproto.identity.requestPlcOperationSignature":
		return xrpc.ErrInvalidRequest("account not found")
	case "com.atproto.server.deactivateAccount":
		return xrpc.ErrInvalidRequest("Account not found")
	case "com.atproto.memberspace.listMembers",
		"com.atproto.space.exportSpaceMeta",
		"com.atproto.space.getSpace":
		params, err := xrpc.GetParams(e, method)
		if err != nil {
			return err
		}
		ref, err := toSpaceRef(params.String("space"))
		if err != nil {
			return err
		}
		if err := assertSpaceAuthority(&spaceAuth{did: did}, ref, scopes.SpaceMatch{}); err != nil {
			return err
		}
		return xrpc.NewError(http.StatusBadRequest, "NotFound", "Repo not found")
	case "app.bsky.actor.getPreferences",
		"com.atproto.repo.listMissingBlobs",
		"com.atproto.server.checkAccountStatus",
		"com.atproto.space.listSpaces":
		return xrpc.NewError(http.StatusBadRequest, "NotFound", "Repo not found")
	case "com.atproto.space.getBlob",
		"com.atproto.space.getLatestCommit",
		"com.atproto.space.getRecord",
		"com.atproto.space.getRepo",
		"com.atproto.space.listBlobs",
		"com.atproto.space.listRecords",
		"com.atproto.space.listRepoOps":
		params, err := xrpc.GetParams(e, method)
		if err != nil {
			return err
		}
		return xrpc.NewError(http.StatusBadRequest, "RepoNotFound", "Could not find repo for DID: "+params.String("repo"))
	}
	// These are open to anyone, so only the account's own repo is gone.
	if strings.HasPrefix(method, "com.atproto.sync.") {
		params, err := xrpc.GetParams(e, method)
		if err != nil {
			return err
		}
		if params.String("did") == did {
			return xrpc.NewError(http.StatusBadRequest, "RepoNotFound", "Could not find repo for DID: "+did)
		}
	}
	return xrpc.NewError(http.StatusForbidden, "AccountNotFound", "Account not found")
}

func errNoAccountInfo(did string) error {
	return xrpc.ErrInvalidRequest("Could not find user info for account: " + did)
}

func errUnverifiedToken(e echo.Context) error {
	return xrpc.InvalidToken(e, "Token could not be verified")
}

// requestSession is the session an authenticated request belongs to.
func requestSession(e echo.Context) *sessionClaims {
	claims, _ := e.Get("session").(*sessionClaims)
	return claims
}
