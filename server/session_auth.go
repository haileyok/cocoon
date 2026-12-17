package server

import (
	"errors"
	"net/http"
	"time"

	"github.com/haileyok/cocoon/internal/helpers"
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
	if err != nil {
		return sessionTokenError(e, "InvalidToken", "Token could not be verified")
	}
	e.Set("token", token)
	e.Set("did", claims.Did)
	e.Set("session", claims)

	// Signing out takes any token that names a session. Clients send the
	// refresh token, and may well do it late, so as in the reference neither
	// an expired token nor a session that is already over is an error.
	if e.Path() == deleteSessionRoute {
		e.Set("credentialKind", credentialLegacyAccess)
		if claims.isRefresh() {
			e.Set("credentialKind", credentialLegacyRefresh)
		}
		return next(e)
	}

	if claims.isRefresh() != (e.Path() == refreshSessionRoute) {
		return sessionTokenError(e, "InvalidToken", "Token could not be verified")
	}
	if !time.Now().Before(claims.ExpiresAt) {
		return sessionTokenError(e, "ExpiredToken", "Token has expired")
	}

	if claims.isRefresh() {
		// The handler checks the session as it exchanges the token.
		repo, err := s.getRepoActorByDid(ctx, claims.Did)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return sessionTokenError(e, "InvalidRequest", "Could not find user info for account: "+claims.Did)
		} else if err != nil {
			return s.sessionLookupFailed(e, err)
		}
		e.Set("repo", repo)
		e.Set("credentialKind", credentialLegacyRefresh)
		return next(e)
	}

	// A taken-down account signed in with allowTakendown holds a restricted
	// session, accepted only on the methods the reference PDS opens to its
	// com.atproto.takendown scope. Endpoint policy is permissive by default,
	// so the restriction is enforced here, by path, rather than per route.
	takendown := claims.Scope == takendownScope
	if claims.Scope != accessScope && !takendown || takendown && !takendownSessionAllowed(e) {
		return sessionTokenError(e, "InvalidToken", "Bad token scope")
	}

	repo, err := s.sessionAccount(ctx, claims)
	if errors.Is(err, errSessionEnded) {
		return s.refuseEndedSession(e, claims)
	} else if err != nil {
		return s.sessionLookupFailed(e, err)
	}

	e.Set("repo", repo)
	e.Set("credentialKind", credentialLegacyAccess)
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
		return s.sessionLookupFailed(e, err)
	}
	if err == nil && repo.TakenDown() {
		return accountTakedownError(e)
	}
	return sessionTokenError(e, "ExpiredToken", "Token has been revoked")
}

func (s *Server) sessionLookupFailed(e echo.Context, err error) error {
	s.logger.Error("error looking up session", "error", err)
	return helpers.ServerError(e, nil)
}

// sessionTokenError answers 400, as the reference does for a session token it
// can't accept.
func sessionTokenError(e echo.Context, name, message string) error {
	return e.JSON(http.StatusBadRequest, map[string]string{"error": name, "message": message})
}

// requestSession is the session an authenticated request belongs to.
func requestSession(e echo.Context) *sessionClaims {
	claims, _ := e.Get("session").(*sessionClaims)
	return claims
}
