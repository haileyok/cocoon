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
	"github.com/haileyok/cocoon/internal/xrpc"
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
			// As in the reference's service-auth verifier (xrpc-server
			// verifyJwt): a service token is none of these.
			if typ, _ := token.Header["typ"].(string); isRefusedServiceTokenTyp(typ) {
				return legacyAuthRequired(e, "BadJwtType", fmt.Sprintf("Invalid jwt type %q", typ))
			}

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

			// Expiry is a claim check too: settle it before touching the db.
			exp, ok := claims["exp"].(float64)
			if !ok {
				return legacyAuthRequired(e, "BadJwt", "poorly formatted jwt")
			}
			if exp < float64(time.Now().UTC().Unix()) {
				return helpers.ExpiredTokenError(e)
			}

			maybeDid, ok := claims["iss"].(string)
			if !ok {
				logger.Info("service auth token iss is missing or not a string", "iss", claims["iss"])
				return helpers.InputError(e, nil)
			}
			did = maybeDid

			// iss is unverified until the signature check below, so an
			// unknown one is an authentication failure, not a server error.
			maybeRepo, err := s.getRepoActorByDid(ctx, did)
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return legacyAuthRequired(e, "BadJwtIss", "jwt iss is not an account on this PDS")
			} else if err != nil {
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
			// A bad signature is the caller's failure, never a server error.
			// The reference answers a service token's with 401 BadJwtSignature
			// and a session token's with InvalidToken.
			badSignature := func() error {
				if hasLxm {
					return legacyAuthRequired(e, "BadJwtSignature", "jwt signature does not match jwt issuer")
				}
				return helpers.InvalidTokenError(e)
			}

			// ParseUnverified has already split the token into three parts.
			kpts := strings.Split(tokenstr, ".")
			signingInput := kpts[0] + "." + kpts[1]
			hash := sha256.Sum256([]byte(signingInput))
			rr, ss, err := parseES256KSignature(kpts[2])
			if err != nil {
				logger.Info("bad ES256K signature encoding", "error", err)
				return badSignature()
			}

			if repo == nil {
				sub, ok := claims["sub"].(string)
				if !ok {
					s.logger.Error("no sub claim in ES256K token and repo not set")
					return helpers.InvalidTokenError(e)
				}
				maybeRepo, err := s.getRepoActorByDid(ctx, sub)
				if errors.Is(err, gorm.ErrRecordNotFound) {
					return helpers.InvalidTokenError(e)
				} else if err != nil {
					s.logger.Error("error fetching repo for ES256K verification", "error", err)
					return helpers.ServerError(e, nil)
				}
				repo = maybeRepo
				did = sub
			}

			sk, err := secp256k1secec.NewPrivateKey(repo.SigningKey)
			if err != nil {
				// The key comes from our own db, so only bad stored data
				// gets here: a server fault, not the caller's.
				logger.Error("can't load repo signing key", "did", did, "error", err)
				return helpers.ServerError(e, nil)
			}

			pubKey, ok := sk.Public().(*secp256k1secec.PublicKey)
			if !ok {
				logger.Error("error getting public key from sk")
				return helpers.ServerError(e, nil)
			}

			if !pubKey.VerifyRaw(hash[:], rr, ss) {
				logger.Info("ES256K signature does not verify", "did", did)
				return badSignature()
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
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return helpers.InvalidTokenError(e) // deleted since the check above
			} else if err != nil {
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

		proof, err := s.oauthProvider.DpopManager.CheckProof(e.Request().Method, "https://"+s.config.Hostname+xrpc.OriginalURI(e), e.Request().Header, to.StringPtr(accessToken))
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

		invalid := func() error {
			e.Response().Header().Set("WWW-Authenticate", `DPoP error="invalid_token", error_description="Token is invalid"`)
			e.Response().Header().Add("access-control-expose-headers", "WWW-Authenticate")
			return e.JSON(401, map[string]string{
				"error":             "invalid_token",
				"error_description": "Token is invalid",
			})
		}

		var oauthToken provider.OauthToken
		if err := s.db.Raw(ctx, "SELECT * FROM oauth_tokens WHERE token = ?", nil, accessToken).Scan(&oauthToken).Error; err != nil {
			logger.Error("error finding access token in db", "error", err)
			return helpers.InputError(e, nil)
		}

		if oauthToken.Token == "" {
			return invalid()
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
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return invalid() // deleted since the token was read
		} else if err != nil {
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
// (export the repo, space repos and blobs, sign a PLC operation, mint a
// createAccount token, deactivate), reading preferences, and reporting or
// appealing.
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
		"/xrpc/com.atproto.space.listSpaces",
		"/xrpc/com.atproto.space.exportSpaceMeta",
		"/xrpc/com.atproto.space.getRepo",
		"/xrpc/com.atproto.space.listBlobs",
		"/xrpc/com.atproto.space.getBlob",
		"/xrpc/app.bsky.actor.getPreferences":
		return true
	case "/xrpc/*":
		method, ok := xrpcMethod(e)
		return ok && (method == "com.atproto.moderation.createReport" || strings.HasPrefix(method, "tools.ozone.inbox."))
	}
	return false
}

// legacyAuthRequired answers 401 with an XRPC error name, as the reference's
// AuthRequiredError does.
func legacyAuthRequired(e echo.Context, name, message string) error {
	return e.JSON(401, map[string]string{"error": name, "message": message})
}

// isRefusedServiceTokenTyp reports the JWT types the reference refuses on a
// service token (xrpc-server auth.ts verifyJwt): OAuth access tokens, the
// @atproto packages' refresh tokens, and DPoP proofs.
func isRefusedServiceTokenTyp(typ string) bool {
	switch typ {
	case "at+jwt", "refresh+jwt", "dpop+jwt":
		return true
	}
	return false
}

// parseES256KSignature decodes a compact (r || s) ES256K JWT signature. r and s
// must be canonical, in [1, n): reducing an out-of-range value mod n, as
// NewScalarFromBytes does, would let a second encoding of the same signature
// verify. High-S is still accepted, as the reference verifies service tokens
// with allowMalleableSig.
func parseES256KSignature(seg string) (r, s *secp256k1.Scalar, err error) {
	sig, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return nil, nil, fmt.Errorf("decoding signature: %w", err)
	}
	if len(sig) != 64 {
		return nil, nil, fmt.Errorf("signature is %d bytes, want 64", len(sig))
	}
	if r, err = secp256k1.NewScalarFromCanonicalBytes((*[32]byte)(sig[:32])); err != nil {
		return nil, nil, fmt.Errorf("signature r: %w", err)
	}
	if s, err = secp256k1.NewScalarFromCanonicalBytes((*[32]byte)(sig[32:])); err != nil {
		return nil, nil, fmt.Errorf("signature s: %w", err)
	}
	if r.IsZero() != 0 || s.IsZero() != 0 {
		return nil, nil, errors.New("signature r or s is zero")
	}
	return r, s, nil
}
