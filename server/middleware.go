package server

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/oauth/dpop"
	"github.com/haileyok/cocoon/oauth/oautherr"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/haileyok/cocoon/space"
	"github.com/labstack/echo/v4"
	"gitlab.com/yawning/secp256k1-voi"
	"gorm.io/gorm"
)

func (s *Server) handleAdminMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		setAuthHeaders(e)
		if err := s.requireAdmin(e); err != nil {
			return xrpc.Write(e, err)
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
		scheme, token, err := parseAuthorization(e.Request())
		if err != nil {
			return xrpc.Write(e, err)
		}
		if scheme == schemeBearer {
			// TODO: accept service auth from a configured moderation service (ozone)
			setAuthHeaders(e)
			if token == "" {
				return xrpc.Write(e, errServiceAuth("MissingJwt", "missing jwt"))
			}
			if method, ok := xrpcMethod(e); ok {
				if _, err := parseServiceToken(token, method); err != nil {
					return xrpc.Write(e, err)
				}
			}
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
		// The reference sets them before it reads the header on these three.
		if err == nil || isRefresh || isDelete || e.Path() == "/xrpc/app.bsky.actor.getPreferences" {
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

		if claims := s.sessionMAC.read(token, s.config.Did); claims != nil {
			return s.withSession(e, next, claims)
		}
		read, ok := decodeToken(token)
		typ, _ := read.header["typ"].(string)
		// Nor is a space token sent as a bearer token.
		if !ok || space.IsTokenTyp(typ) {
			return xrpc.InvalidToken(e, "Token could not be verified")
		}
		// A session token has no lxm and a service token always does.
		if read.claims["lxm"] != nil {
			return s.authenticateService(e, next, token)
		}
		return s.authenticateSession(e, next, read)
	}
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
			if t, ok := decodeToken(accessToken); ok && t.claims["iss"] == nil && t.claims["cnf"] == nil {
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

		repo, version, err := s.accountFor(e, oauthToken.Sub)
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return xrpc.InternalError(e, fmt.Errorf("looking up the account of an access token: %w", err))
		}
		// A password reset, a takedown or a deletion ended the session. Where
		// cocoon compares versions the reference deletes the token, and so has
		// to say what it says of an unknown one: it is this answer that makes
		// the official client refresh, or sign out if that fails.
		if err != nil || oauthToken.SessionVersion != version {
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
			if errors.Is(err, dpop.ErrUseDpopNonce) {
				return refuseProof(e, err)
			}
			return refuseOauthRequest(e, "invalid_dpop_proof", "DPoP proof replayed")
		}

		e.Set("repo", repo)
		e.Set("did", oauthToken.Sub)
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
