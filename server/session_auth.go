package server

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

const (
	refreshSessionRoute = "/xrpc/com.atproto.server.refreshSession"
	deleteSessionRoute  = "/xrpc/com.atproto.server.deleteSession"
)

// authenticateSession authenticates a request by its session token, as the
// reference PDS's AuthVerifier does: refreshSession takes a refresh token, and
// every other method an access token whose scope allows it.
func (s *Server) authenticateSession(e echo.Context, next echo.HandlerFunc, token string) error {
	ctx := e.Request().Context()
	claims, err := s.parseSessionToken(token)
	if errors.Is(err, errNotSessionToken) {
		return xrpc.InvalidToken(e, "Malformed token")
	} else if err != nil {
		return errUnverifiedToken(e)
	}
	e.Set("token", token)
	e.Set("did", claims.Did)
	e.Set("session", claims)

	// Signing out takes any token that names a session. Clients send the
	// refresh token, and may well do it late, so as in the reference neither
	// an expired token nor a session that is already over is an error.
	if e.Path() == deleteSessionRoute {
		if !claims.isRefresh() && !claims.isAccess() {
			return errUnverifiedToken(e)
		}
		e.Set("credentialKind", credentialLegacyAccess)
		if claims.isRefresh() {
			e.Set("credentialKind", credentialLegacyRefresh)
		}
		return next(e)
	}

	if claims.isRefresh() != (e.Path() == refreshSessionRoute) {
		return errUnverifiedToken(e)
	}
	if !time.Now().Before(claims.ExpiresAt) {
		return xrpc.ExpiredToken(e)
	}

	if claims.isRefresh() {
		// The handler checks the session as it exchanges the token.
		repo, err := s.getRepoActorByDid(ctx, claims.Did)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return xrpc.InvalidRequest(e, "Could not find user info for account: "+claims.Did)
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

	repo, err := s.sessionAccount(ctx, claims)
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

// refuseEndedSession answers a genuine token whose session is over. A takedown
// ends an account's sessions here, where the reference leaves the tokens and
// refuses each request, so say what the reference does: an app has to be able
// to tell its user why. For anything else a client should refresh, which a
// live session allows, and drop the session if that fails. ExpiredToken is
// what makes the official one do so.
func (s *Server) refuseEndedSession(e echo.Context, claims *sessionClaims) error {
	repo, err := s.getRepoActorByDid(e.Request().Context(), claims.Did)
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return xrpc.InternalError(e, fmt.Errorf("looking up session: %w", err))
	}
	if err == nil && repo.TakenDown() {
		return accountTakedownError(e)
	}
	return xrpc.Fail(e, http.StatusBadRequest, "ExpiredToken", "Token has been revoked")
}

func errUnverifiedToken(e echo.Context) error {
	return xrpc.InvalidToken(e, "Token could not be verified")
}

// requestSession is the session an authenticated request belongs to.
func requestSession(e echo.Context) *sessionClaims {
	claims, _ := e.Get("session").(*sessionClaims)
	return claims
}
