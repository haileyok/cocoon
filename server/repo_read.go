package server

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"strings"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// isAdminBasicAuth reports whether the request carries the admin's basic
// auth credentials. The password is compared in constant time, over SHA-256
// digests so that its length doesn't show either.
func (s *Server) isAdminBasicAuth(e echo.Context) bool {
	username, password, ok := e.Request().BasicAuth()
	if !ok || s.config.AdminPassword == "" {
		return false
	}
	got, want := sha256.Sum256([]byte(password)), sha256.Sum256([]byte(s.config.AdminPassword))
	passwordOK := subtle.ConstantTimeCompare(got[:], want[:]) == 1
	return passwordOK && username == "admin"
}

// repoNotServedKey is the echo context key that the read middleware sets for a
// getRecord whose repo is not here, or is hidden because it is inactive. The
// handler asks the AppView then, as the reference's does.
const repoNotServedKey = "repoNotServed"

func (s *Server) handleRepoReadMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		ctx := e.Request().Context()
		// Read the parameters as the handlers do. e.QueryParam takes the first
		// value even if it is empty, so for "did=&did=X" it names no repo while
		// GetParams names X, and X would be served unchecked.
		nsid := strings.TrimPrefix(e.Request().URL.Path, "/xrpc/")
		params, err := xrpc.GetParams(e, nsid)
		if err != nil {
			return xrpc.Write(e, err)
		}
		syncRead := strings.HasPrefix(nsid, "com.atproto.sync.")
		var did string
		if syncRead {
			did = params.String("did")
		} else {
			// Resolve a handle exactly as the handlers do, so whatever
			// account a handler serves is the one checked here.
			if repo := params.String("repo"); repo != "" {
				resolved, err := s.resolveRepoIdent(ctx, repo)
				e.Set(resolvedRepoKey, resolvedRepo{ident: repo, did: resolved, err: err})
				if errors.Is(err, gorm.ErrRecordNotFound) || errors.Is(err, errInvalidRepoIdent) {
					return next(e)
				}
				if err != nil {
					return helpers.ServerError(e, nil)
				}
				did = resolved
			}
		}
		if did == "" {
			return next(e)
		}
		repo, err := s.getRepoActorByDid(ctx, did)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			e.Set(repoNotServedKey, true)
			return next(e)
		}
		if err != nil {
			return helpers.ServerError(e, nil)
		}
		allow := func(e echo.Context) error {
			e.Set("inactiveRepoRead", did)
			return next(e)
		}
		if repo.Active() {
			return next(e)
		}

		// An inactive repo is hidden, except from the admin and, on sync
		// reads, from its owner, so the owner can still export it to move
		// elsewhere. The reference PDS's assertRepoAvailability makes the same
		// exception for a taken-down repo as for a deactivated one.
		deny := func() error { return helpers.InputError(e, to.StringPtr("RepoDeactivated")) }
		if repo.Repo.TakenDown() {
			// The admin can read a taken-down repo through any read method.
			if s.isAdminBasicAuth(e) {
				return allow(e)
			}
			deny = func() error { return helpers.InputError(e, to.StringPtr("RepoTakendown")) }
		}
		if nsid == "com.atproto.repo.getRecord" {
			e.Set(repoNotServedKey, true)
			return next(e)
		}
		if !syncRead || e.Request().Header.Get("Authorization") == "" {
			return deny()
		}
		if _, _, ok := e.Request().BasicAuth(); ok {
			if s.isAdminBasicAuth(e) {
				return allow(e)
			}
			return deny()
		}
		parts := strings.Split(e.Request().Header.Get("Authorization"), " ")
		if len(parts) != 2 || (!strings.EqualFold(parts[0], "Bearer") && parts[0] != "DPoP") {
			return helpers.InvalidTokenError(e)
		}
		// Only verified account sessions grant access to an inactive owner's data.
		owner := func(e echo.Context) error {
			kind := e.Get("credentialKind")
			if e.Get("did") != did || (kind != credentialLegacyAccess && kind != credentialOAuth) {
				return deny()
			}
			return allow(e)
		}
		return s.handleLegacySessionMiddleware(s.handleOauthSessionMiddleware(owner))(e)
	}
}
