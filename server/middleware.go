package server

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/oauth/dpop"
	"github.com/haileyok/cocoon/oauth/oautherr"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/haileyok/cocoon/space"
	"github.com/labstack/echo/v4"
	"gitlab.com/yawning/secp256k1-voi"
	secp256k1secec "gitlab.com/yawning/secp256k1-voi/secec"
	"gorm.io/gorm"
)

func (s *Server) handleAdminMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		setAuthHeaders(e)
		if !s.isAdminBasicAuth(e) {
			return xrpc.Fail(e, http.StatusUnauthorized, "AuthenticationRequired", "Authentication Required")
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
		scheme, _, err := parseAuthorization(e.Request())
		if err != nil {
			return xrpc.Write(e, err)
		}
		if scheme == schemeBearer {
			// TODO: accept service auth from a configured moderation service (ozone)
			setAuthHeaders(e)
			return xrpc.Fail(e, http.StatusUnauthorized, "UntrustedIss", "Untrusted issuer")
		}
		return admin(e)
	}
}

// handleLegacySessionMiddleware authenticates a request that carries a bearer
// token: a password session's, or a service token. One with a DPoP token is
// passed on for handleOauthSessionMiddleware, which follows it on every route.
func (s *Server) handleLegacySessionMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		isRefresh := e.Path() == "/xrpc/com.atproto.server.refreshSession"
		isDelete := e.Path() == "/xrpc/com.atproto.server.deleteSession"
		scheme, token, err := parseAuthorization(e.Request())
		if err == nil || isRefresh || isDelete {
			setAuthHeaders(e)
		}
		if err != nil {
			return xrpc.Write(e, err)
		}
		switch {
		case scheme == "", isRefresh && scheme != schemeBearer:
			return xrpc.AuthMissing(e)
		case scheme == schemeDPoP: // deleteSession ends an OAuth session too
			return next(e)
		case isDelete && scheme != schemeBearer:
			return xrpc.AuthMissing(e)
		case scheme != schemeBearer:
			// Among them a space credential, which is not an account session.
			return xrpc.InvalidToken(e, "Unexpected authorization type")
		}

		header, claims, ok := decodeToken(token)
		typ, _ := header["typ"].(string)
		// Nor is a space token sent as a bearer token.
		if !ok || space.IsTokenTyp(typ) {
			return xrpc.InvalidToken(e, "Token could not be verified")
		}
		// A session token has no lxm and a service token always does.
		if claims["lxm"] != nil {
			return s.authenticateService(e, next, token)
		}
		return s.authenticateSession(e, next, token)
	}
}

// authenticateSession authenticates a request by its session token.
func (s *Server) authenticateSession(e echo.Context, next echo.HandlerFunc, tokenstr string) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "authenticateSession")
	isRefresh := e.Path() == "/xrpc/com.atproto.server.refreshSession"
	token, _, err := new(jwt.Parser).ParseUnverified(tokenstr, jwt.MapClaims{})
	if err != nil {
		return helpers.InvalidTokenError(e)
	}
	claims := token.Claims.(jwt.MapClaims)
	var did string
	var repo *models.RepoActor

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
		badSignature := func() error { return helpers.InvalidTokenError(e) }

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
	if scope == "com.atproto.refresh" && e.Request().URL.Path == "/xrpc/com.atproto.server.deleteSession" {
		isRefresh = true
	}

	// A taken-down account signed in with allowTakendown holds a restricted
	// session, accepted only on the methods the reference PDS opens to its
	// com.atproto.takendown scope. Endpoint policy is permissive by default,
	// so the restriction is enforced here, by path, rather than per route.
	takendown := !isRefresh && scope == takendownScope
	if isRefresh && scope != "com.atproto.refresh" {
		return helpers.InvalidTokenError(e)
	} else if !isRefresh && scope != "com.atproto.access" && !takendown {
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
	// signout and refresh rotation actually revoke them.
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
	}
	e.Set("credentialKind", kind)
	// On the methods it may reach, a takendown session acts as an access
	// session; getServiceAuth narrows what it may mint.
	e.Set("takendownSession", takendown)

	// The credential is valid by now, so an error from here on is the
	// handler's own. Return it as is so echo logs and reports it.
	return next(e)
}

// handleOauthSessionMiddleware authenticates a request that carries a DPoP
// token, and applies the endpoint policy to that and to what
// handleLegacySessionMiddleware authenticated.
func (s *Server) handleOauthSessionMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		ctx := e.Request().Context()
		scheme, accessToken, err := parseAuthorization(e.Request())
		if err != nil {
			return xrpc.Write(e, err)
		}
		setAuthHeaders(e)
		if scheme == "" {
			return xrpc.AuthMissing(e)
		}
		if scheme != schemeDPoP {
			return s.authorizeEndpoint(e, next)
		}

		if nonce := s.oauthProvider.NextNonce(); nonce != "" {
			e.Response().Header().Set("DPoP-Nonce", nonce)
			e.Response().Header().Add("Access-Control-Expose-Headers", "DPoP-Nonce")
		}

		proof, err := s.oauthProvider.DpopManager.CheckProof(e.Request().Method, "https://"+s.config.Hostname+xrpc.OriginalURI(e), e.Request().Header, &accessToken)
		if err != nil {
			if !errors.Is(err, dpop.ErrUseDpopNonce) { // every client's first request
				s.logger.Info("refused a DPoP proof", "error", err)
			}
			return refuseProof(e, err)
		}

		var oauthToken provider.OauthToken
		if err := s.db.Raw(ctx, "SELECT * FROM oauth_tokens WHERE token = ?", nil, accessToken).Scan(&oauthToken).Error; err != nil {
			return xrpc.InternalError(e, fmt.Errorf("looking up an access token: %w", err))
		}
		if oauthToken.Token == "" {
			// Not one of ours, or no longer.
			if strings.Count(accessToken, ".") != 2 {
				return refuseOauthRequest(e, "invalid_token", "Malformed token")
			}
			if _, claims, ok := decodeToken(accessToken); ok && claims["iss"] == nil && claims["cnf"] == nil {
				// A password session's token, sent with the wrong scheme. (Our
				// OAuth tokens name no issuer either, but are bound to a key.)
				return refuseOauthRequest(e, "invalid_token", `missing required "iss" claim`)
			}
			return refuseOauthRequest(e, "invalid_token", "Invalid token")
		}
		if proof == nil {
			return refuseOauthRequest(e, "invalid_dpop_proof", "DPoP proof required")
		}
		if jkt := oauthToken.Parameters.DpopJkt; jkt == nil || *jkt != proof.JKT {
			return refuseOauthRequest(e, "invalid_token", "Invalid DPoP key binding")
		}
		if time.Now().After(oauthToken.ExpiresAt) {
			return refuseOauthRequest(e, "invalid_token", "Token expired at "+oauthToken.ExpiresAt.UTC().Format("2006-01-02T15:04:05.000Z"))
		}

		repo, err := s.getRepoActorByDid(ctx, oauthToken.Sub)
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return xrpc.InternalError(e, fmt.Errorf("looking up the account of an access token: %w", err))
		}
		// A password reset, a takedown or a deletion ended the session. Where
		// cocoon compares versions the reference deletes the token, and so has
		// to say what it says of an unknown one: it is this answer that makes
		// the official client refresh, or sign out if that fails.
		if err != nil || oauthToken.SessionVersion != repo.SessionVersion {
			return refuseOauthRequest(e, "invalid_token", "Invalid token")
		}

		// Record the proof only now that it is bound to a live token, so
		// requests without a valid token cannot fill the cache, but before
		// the request proceeds. It counts against the account's share, so
		// one account cannot fill the cache for everyone.
		if err := s.oauthProvider.DpopManager.ConsumeResourceProof(proof, oauthToken.Sub); err != nil {
			if errors.Is(err, dpop.ErrReplayCacheFull) {
				return replayCacheFull(e)
			}
			return refuseOauthRequest(e, "invalid_dpop_proof", "DPoP proof replayed")
		}

		e.Set("repo", repo)
		e.Set("did", repo.Repo.Did)
		e.Set("token", accessToken)
		e.Set("scopes", strings.Split(oauthToken.Parameters.Scope, " "))
		e.Set("credentialKind", credentialOAuth)

		return s.authorizeEndpoint(e, next)
	}
}

// refuseProof answers a resource request whose DPoP proof CheckProof refused.
func refuseProof(e echo.Context, err error) error {
	var oe *oautherr.Error
	switch {
	case errors.As(err, &oe):
		return refuseOauthRequest(e, oe.Code, oe.Description)
	case errors.Is(err, dpop.ErrUseDpopNonce):
		return refuseOauthRequest(e, "use_dpop_nonce", "Authorization server requires nonce in DPoP proof")
	}
	return refuseOauthRequest(e, "invalid_dpop_proof", "Failed to verify DPoP proof")
}

// dpopAlgs are the algorithms the reference names in its challenges.
const dpopAlgs = "RS256 RS384 RS512 PS256 PS384 PS512 ES256 ES256K ES384 ES512"

// refuseOauthRequest answers a resource request that failed on its token or its
// proof: an XRPC error body with the OAuth error in it, and the challenge that
// OAuth clients go by. Like the reference it leaves a description that holds a
// double quote out of the challenge, rather than escape it.
func refuseOauthRequest(e echo.Context, code, description string) error {
	challenge := fmt.Sprintf(`DPoP algs="%s", error="%s"`, dpopAlgs, code)
	if !strings.Contains(description, `"`) {
		challenge += fmt.Sprintf(`, error_description="%s"`, description)
	}
	h := e.Response().Header()
	h.Set("WWW-Authenticate", challenge)
	h.Add("Access-Control-Expose-Headers", "WWW-Authenticate")
	return xrpc.Fail(e, http.StatusUnauthorized, code, description)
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
