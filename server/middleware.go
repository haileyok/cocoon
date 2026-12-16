package server

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/dpop"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/haileyok/cocoon/space"
	"github.com/labstack/echo/v4"
	"gitlab.com/yawning/secp256k1-voi"
	secp256k1secec "gitlab.com/yawning/secp256k1-voi/secec"
	"gorm.io/gorm"
)

func (s *Server) handleAdminMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		if !s.isAdminBasicAuth(e) {
			return e.JSON(401, map[string]string{"error": "AuthenticationRequired"})
		}

		if err := next(e); err != nil {
			e.Error(err)
		}

		return nil
	}
}

func (s *Server) handleModeratorMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	admin := s.handleAdminMiddleware(next)
	return func(e echo.Context) error {
		if strings.HasPrefix(e.Request().Header.Get("authorization"), "Bearer ") {
			// TODO: accept service auth from a configured moderation service (ozone)
			return e.JSON(401, map[string]string{"error": "UntrustedIss"})
		}
		return admin(e)
	}
}

func (s *Server) handleLegacySessionMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		ctx := e.Request().Context()
		logger := s.logger.With("name", "handleLegacySessionMiddleware")

		authheader := e.Request().Header.Get("authorization")
		if authheader == "" {
			return e.JSON(401, map[string]string{"error": "Unauthorized"})
		}

		pts := strings.Split(authheader, " ")
		if len(pts) != 2 {
			return helpers.ServerError(e, nil)
		}

		isRefresh := e.Request().URL.Path == "/xrpc/com.atproto.server.refreshSession"
		if isRefresh && !strings.EqualFold(pts[0], "Bearer") {
			return helpers.InvalidTokenError(e)
		}

		// move on to oauth session middleware if this is a dpop token
		if pts[0] == "DPoP" {
			return next(e)
		}

		// A space credential is not an account session. Parsing it as one would
		// look up its space URI as an account.
		if strings.EqualFold(pts[0], space.CredentialScheme) {
			return helpers.InvalidTokenError(e)
		}

		tokenstr := pts[1]
		token, _, err := new(jwt.Parser).ParseUnverified(tokenstr, jwt.MapClaims{})
		if err != nil {
			return helpers.InvalidTokenError(e)
		}
		claims, ok := token.Claims.(jwt.MapClaims)
		if !ok {
			return helpers.InvalidTokenError(e)
		}
		// Nor is a space token sent as a bearer token.
		if typ, _ := token.Header["typ"].(string); space.IsTokenTyp(typ) {
			return helpers.InvalidTokenError(e)
		}

		var did string
		var repo *models.RepoActor

		// service auth tokens
		lxm, hasLxm := claims["lxm"]
		if hasLxm {
			// Compare against the method actually routed to, not the raw URL:
			// its query string could otherwise supply the "method".
			method, ok := xrpcMethod(e)
			if !ok || lxm != method {
				logger.Error("service auth lxm incorrect", "lxm", lxm, "expected", method)
				return helpers.InputError(e, nil)
			}
			if isProtectedMethod(method) {
				return e.JSON(400, map[string]string{"error": "InvalidToken", "message": "Bad token method"})
			}
			if !serviceTokenMethods[method] {
				return e.JSON(400, map[string]string{"error": "InvalidToken", "message": "Bad token method"})
			}

			if aud, _ := claims["aud"].(string); aud != s.config.Did {
				logger.Error("service auth aud incorrect", "aud", aud, "expected", s.config.Did)
				return helpers.InputError(e, nil)
			}

			maybeDid, ok := claims["iss"].(string)
			if !ok {
				logger.Error("no iss in service auth token", "error", err)
				return helpers.InputError(e, nil)
			}
			did = maybeDid

			maybeRepo, err := s.getRepoActorByDid(ctx, did)
			if err != nil {
				logger.Error("error fetching repo", "error", err)
				return helpers.ServerError(e, nil)
			}
			repo = maybeRepo
		}

		if token.Header["alg"] != "ES256K" {
			token, err = new(jwt.Parser).Parse(tokenstr, func(t *jwt.Token) (any, error) {
				if _, ok := t.Method.(*jwt.SigningMethodECDSA); !ok {
					return nil, fmt.Errorf("unsupported signing method: %v", t.Header["alg"])
				}
				return s.privateKey.Public(), nil
			})
			if err != nil {
				logger.Error("error parsing jwt", "error", err)
				return helpers.ExpiredTokenError(e)
			}

			if !token.Valid {
				return helpers.InvalidTokenError(e)
			}
		} else {
			kpts := strings.Split(tokenstr, ".")
			signingInput := kpts[0] + "." + kpts[1]
			hash := sha256.Sum256([]byte(signingInput))
			sigBytes, err := base64.RawURLEncoding.DecodeString(kpts[2])
			if err != nil {
				logger.Error("error decoding signature bytes", "error", err)
				return helpers.ServerError(e, nil)
			}

			if len(sigBytes) != 64 {
				logger.Error("incorrect sigbytes length", "length", len(sigBytes))
				return helpers.ServerError(e, nil)
			}

			rBytes := sigBytes[:32]
			sBytes := sigBytes[32:]
			rr, _ := secp256k1.NewScalarFromBytes((*[32]byte)(rBytes))
			ss, _ := secp256k1.NewScalarFromBytes((*[32]byte)(sBytes))

			if repo == nil {
				sub, ok := claims["sub"].(string)
				if !ok {
					s.logger.Error("no sub claim in ES256K token and repo not set")
					return helpers.InvalidTokenError(e)
				}
				maybeRepo, err := s.getRepoActorByDid(ctx, sub)
				if err != nil {
					s.logger.Error("error fetching repo for ES256K verification", "error", err)
					return helpers.ServerError(e, nil)
				}
				repo = maybeRepo
				did = sub
			}

			sk, err := secp256k1secec.NewPrivateKey(repo.SigningKey)
			if err != nil {
				logger.Error("can't load private key", "error", err)
				return err
			}

			pubKey, ok := sk.Public().(*secp256k1secec.PublicKey)
			if !ok {
				logger.Error("error getting public key from sk")
				return helpers.ServerError(e, nil)
			}

			verified := pubKey.VerifyRaw(hash[:], rr, ss)
			if !verified {
				logger.Error("error verifying", "error", err)
				return helpers.ServerError(e, nil)
			}
		}

		scope, _ := claims["scope"].(string)

		// deleteSession revokes the session a refresh token belongs to, as in
		// the reference PDS, which is what official clients send there. Access
		// tokens are still accepted on it, and revoke their own session.
		if !hasLxm && scope == "com.atproto.refresh" && e.Request().URL.Path == "/xrpc/com.atproto.server.deleteSession" {
			isRefresh = true
		}

		// A taken-down account signed in with allowTakendown holds a restricted
		// session, accepted only on the methods the reference PDS opens to its
		// com.atproto.takendown scope. Endpoint policy is permissive by default,
		// so the restriction is enforced here, by path, rather than per route.
		takendown := !hasLxm && !isRefresh && scope == takendownScope
		if isRefresh && (hasLxm || scope != "com.atproto.refresh") {
			return helpers.InvalidTokenError(e)
		} else if !hasLxm && !isRefresh && scope != "com.atproto.access" && !takendown {
			return helpers.InvalidTokenError(e)
		}
		if takendown && !takendownSessionAllowed(e) {
			return e.JSON(400, map[string]string{"error": "InvalidToken", "message": "Bad token scope"})
		}

		table := "tokens"
		if isRefresh {
			table = "refresh_tokens"
		}

		// session tokens (access and refresh) must still exist in the db, so that
		// signout and refresh rotation actually revoke them. service-auth tokens
		// (lxm) are stateless and are not tracked there.
		if !hasLxm {
			type Result struct {
				Found bool
			}
			var result Result
			if err := s.db.Raw(ctx, "SELECT EXISTS(SELECT 1 FROM "+table+" t JOIN repos r ON r.did = t.did WHERE t.token = ? AND t.session_version = r.session_version) AS found", nil, tokenstr).Scan(&result).Error; err != nil {
				if err == gorm.ErrRecordNotFound {
					return helpers.InvalidTokenError(e)
				}

				logger.Error("error getting token from db", "error", err)
				return helpers.ServerError(e, nil)
			}

			if !result.Found {
				return helpers.InvalidTokenError(e)
			}
		}

		exp, ok := claims["exp"].(float64)
		if !ok {
			logger.Error("error getting iat from token")
			return helpers.ServerError(e, nil)
		}

		if exp < float64(time.Now().UTC().Unix()) {
			return helpers.ExpiredTokenError(e)
		}

		if repo == nil {
			maybeRepo, err := s.getRepoActorByDid(ctx, claims["sub"].(string))
			if err != nil {
				logger.Error("error fetching repo", "error", err)
				return helpers.ServerError(e, nil)
			}
			repo = maybeRepo
			did = repo.Repo.Did
		}

		e.Set("repo", repo)
		e.Set("did", did)
		e.Set("token", tokenstr)
		e.Set("legacyRefresh", isRefresh)
		kind := credentialLegacyAccess
		if isRefresh {
			kind = credentialLegacyRefresh
		} else if hasLxm {
			kind = credentialService
		}
		e.Set("credentialKind", kind)
		// On the methods it may reach, a takendown session acts as an access
		// session; getServiceAuth narrows what it may mint.
		e.Set("takendownSession", takendown)

		// The credential is valid by now, so an error from here on is the
		// handler's own. Return it as is so echo logs and reports it.
		return next(e)
	}
}

func (s *Server) handleOauthSessionMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		ctx := e.Request().Context()
		logger := s.logger.With("name", "handleOauthSessionMiddleware")

		authheader := e.Request().Header.Get("authorization")
		if authheader == "" {
			return e.JSON(401, map[string]string{"error": "Unauthorized"})
		}

		pts := strings.Split(authheader, " ")
		if len(pts) != 2 {
			return helpers.ServerError(e, nil)
		}

		if pts[0] != "DPoP" {
			return s.authorizeEndpoint(e, next)
		}

		accessToken := pts[1]

		nonce := s.oauthProvider.NextNonce()
		if nonce != "" {
			e.Response().Header().Set("DPoP-Nonce", nonce)
			e.Response().Header().Add("access-control-expose-headers", "DPoP-Nonce")
		}

		proof, err := s.oauthProvider.DpopManager.CheckProof(e.Request().Method, "https://"+s.config.Hostname+e.Request().URL.String(), e.Request().Header, to.StringPtr(accessToken))
		if err != nil {
			if errors.Is(err, dpop.ErrUseDpopNonce) {
				e.Response().Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
				e.Response().Header().Add("access-control-expose-headers", "WWW-Authenticate")
				return e.JSON(401, map[string]string{
					"error": "use_dpop_nonce",
				})
			}
			logger.Error("invalid dpop proof", "error", err)
			return helpers.InputError(e, nil)
		}

		if proof == nil {
			logger.Error("No DPoP proof")
			return helpers.InputError(e, nil)
		}

		var oauthToken provider.OauthToken
		if err := s.db.Raw(ctx, "SELECT * FROM oauth_tokens WHERE token = ?", nil, accessToken).Scan(&oauthToken).Error; err != nil {
			logger.Error("error finding access token in db", "error", err)
			return helpers.InputError(e, nil)
		}

		if oauthToken.Token == "" {
			e.Response().Header().Set("WWW-Authenticate", `DPoP error="invalid_token", error_description="Token is invalid"`)
			e.Response().Header().Add("access-control-expose-headers", "WWW-Authenticate")
			return e.JSON(401, map[string]string{
				"error":             "invalid_token",
				"error_description": "Token is invalid",
			})
		}

		if *oauthToken.Parameters.DpopJkt != proof.JKT {
			logger.Error("jkt mismatch", "token", oauthToken.Parameters.DpopJkt, "proof", proof.JKT)
			return helpers.InputError(e, to.StringPtr("dpop jkt mismatch"))
		}

		if time.Now().After(oauthToken.ExpiresAt) {
			e.Response().Header().Set("WWW-Authenticate", `DPoP error="invalid_token", error_description="Token expired"`)
			e.Response().Header().Add("access-control-expose-headers", "WWW-Authenticate")
			return e.JSON(401, map[string]string{
				"error":             "invalid_token",
				"error_description": "Token expired",
			})
		}

		repo, err := s.getRepoActorByDid(ctx, oauthToken.Sub)
		if err != nil {
			logger.Error("could not find actor in db", "error", err)
			return helpers.ServerError(e, nil)
		}
		if oauthToken.SessionVersion != repo.SessionVersion {
			return helpers.InvalidTokenError(e)
		}

		// Record the proof only now that it is bound to a live token, so
		// requests without a valid token cannot fill the cache, but before
		// the request proceeds. It counts against the account's share, so
		// one account cannot fill the cache for everyone.
		if err := s.oauthProvider.DpopManager.ConsumeResourceProof(proof, oauthToken.Sub); err != nil {
			if errors.Is(err, dpop.ErrReplayCacheFull) {
				return replayCacheFull(e)
			}
			e.Response().Header().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof", error_description="DPoP proof replayed"`)
			e.Response().Header().Add("access-control-expose-headers", "WWW-Authenticate")
			return e.JSON(401, map[string]string{
				"error":             "invalid_dpop_proof",
				"error_description": "DPoP proof replayed",
			})
		}

		e.Set("repo", repo)
		e.Set("did", repo.Repo.Did)
		e.Set("token", accessToken)
		e.Set("scopes", strings.Split(oauthToken.Parameters.Scope, " "))
		e.Set("credentialKind", credentialOAuth)

		return s.authorizeEndpoint(e, next)
	}
}

// takendownSessionAllowed lists what a taken-down account's restricted
// session may call: the methods the reference PDS opens to its
// com.atproto.takendown auth scope that cocoon serves. They cover leaving
// (export the repo and blobs, sign a PLC operation, mint a createAccount
// token, deactivate), reading preferences, and reporting or appealing.
//
// It goes by the route echo matched, not the decoded path, so a
// percent-encoded name of a local method can't reach the service proxy.
// Through the proxy, as in the reference's pipethrough, only reports and
// ozone inbox methods are open.
func takendownSessionAllowed(e echo.Context) bool {
	switch e.Path() {
	case "/xrpc/com.atproto.server.getServiceAuth",
		"/xrpc/com.atproto.server.deactivateAccount",
		"/xrpc/com.atproto.identity.requestPlcOperationSignature",
		"/xrpc/com.atproto.identity.signPlcOperation",
		"/xrpc/com.atproto.sync.getRepo",
		"/xrpc/com.atproto.sync.getBlob",
		"/xrpc/com.atproto.sync.listBlobs",
		"/xrpc/app.bsky.actor.getPreferences":
		return true
	case "/xrpc/*":
		method, ok := xrpcMethod(e)
		return ok && (method == "com.atproto.moderation.createReport" || strings.HasPrefix(method, "tools.ozone.inbox."))
	}
	return false
}
