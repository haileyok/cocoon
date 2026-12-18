package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/metrics"
	"github.com/haileyok/cocoon/oauth"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/dpop"
	"github.com/haileyok/cocoon/oauth/oautherr"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/haileyok/cocoon/oauth/scopes"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

type OauthTokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	// RefreshToken is absent for a client that may not refresh.
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope"`
	ExpiresIn    int64  `json:"expires_in"`
	Sub          string `json:"sub"`
}

func (s *Server) handleOauthToken(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleOauthToken")
	s.setOauthResponseHeaders(e)

	params, err := readOauthParams(e.Request())
	if err != nil {
		return oauthError(e, logger, "unreadable token request", err)
	}
	req, err := readTokenRequest(params)
	if err != nil {
		return oauthError(e, logger, "invalid token request", err)
	}

	proof, err := s.oauthProvider.DpopManager.CheckProof(e.Request().Method, e.Request().URL.String(), e.Request().Header, nil)
	if err != nil {
		return oauthError(e, logger, "invalid dpop proof", err)
	}

	client, clientAuth, err := s.oauthProvider.AuthenticateClient(e.Request().Context(), req.AuthenticateClientRequestBase, proof, &provider.AuthenticateClientOptions{
		AllowMissingDpopProof: true,
	})
	if err != nil {
		logger.Error("error authenticating client", "client_id", logText(req.ClientID), "error", err)
		return oautherr.Respond(e, err)
	}
	// Every client here is DPoP-bound. Like the reference's authenticateClient
	// at the token endpoint, refuse a request without a proof before the code
	// or refresh token is looked up: the code is not consumed, and the session
	// is not revoked.
	if client.Metadata.DpopBoundAccessTokens && proof == nil {
		return oauthError(e, logger, "no dpop proof", dpop.ErrProofRequired)
	}

	if err := checkGrantType(req.GrantType, client.Metadata.GrantTypes); err != nil {
		return oauthError(e, logger, "grant type refused", err)
	}

	if req.GrantType == "authorization_code" {
		code := req.Code

		// Find the code without consuming it, check the request against it,
		// record the proof and assertion, and only then consume it. A replayed
		// proof or assertion, or a full replay pool, is then refused with the
		// code kept, so the client can retry: the reference checks replays
		// before consuming the code. Any check on the code itself that fails
		// still consumes it, as in the reference (RFC 6749 §4.1.2, §10.5).
		var authReq provider.OauthAuthorizationRequest
		if err := s.db.Raw(ctx, "SELECT * FROM oauth_authorization_requests WHERE code = ?", nil, code).Scan(&authReq).Error; err != nil {
			return oauthError(e, logger, "error finding authorization request", err)
		}
		// consumeCode consumes the code, and revokes on a reused code, under a
		// context detached from the caller. A client going away must not
		// leave a code it failed to redeem usable, or cut short the
		// revocation that a second use of a code triggers.
		consumeCode := func() (bool, error) {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			return s.consumeAuthorizationCode(cleanupCtx, code)
		}
		// rejectCode consumes the code after a failed check, then answers
		// with refusal.
		rejectCode := func(refusal error) error {
			if _, err := consumeCode(); err != nil {
				return oauthError(e, logger, "error consuming rejected authorization code", err)
			}
			return oauthError(e, logger, "authorization code refused", refusal)
		}
		if authReq.Sub == nil || authReq.Code == nil {
			return rejectCode(invalidGrant("%s", unknownCode(code)))
		}
		if !time.Now().Before(authReq.ExpiresAt) {
			return rejectCode(invalidGrant("This code has expired"))
		}

		if client.Metadata.ClientID != authReq.ClientId {
			return rejectCode(invalidGrant("Token was not issued to this client"))
		}
		if !dpopJktMatches(authReq.Parameters.DpopJkt, proof) {
			return rejectCode(invalidGrant("DPoP proof does not match the expected JKT"))
		}
		if description, err := checkClientBinding(authReq.ClientAuth, *clientAuth); description != "" {
			return rejectCode(oautherr.New(oautherr.InvalidGrant, description, err))
		}
		// Standard authorization can bind the key at the token endpoint.
		if authReq.Parameters.DpopJkt == nil && proof != nil {
			authReq.Parameters.DpopJkt = to.StringPtr(proof.JKT)
		}

		if req.RedirectURI != authReq.Parameters.RedirectURI {
			return rejectCode(invalidGrant("The redirect_uri parameter must match the one used in the authorization request"))
		}

		if authReq.Parameters.CodeChallenge != nil {
			if req.CodeVerifier == nil {
				return rejectCode(invalidGrant("code_verifier is required"))
			}
			if err := verifyPKCE(*authReq.Parameters.CodeChallenge, authReq.Parameters.CodeChallengeMethod, *req.CodeVerifier); err != nil {
				return rejectCode(oautherr.New(oautherr.InvalidGrant, "Invalid code_verifier", err))
			}
		} else if req.CodeVerifier != nil {
			return rejectCode(oautherr.New(oautherr.InvalidRequest, "code_challenge parameter wasn't provided", nil))
		}

		repo, err := s.getRepoActorByDid(ctx, *authReq.Sub)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return rejectCode(invalidGrant("Account no longer exists"))
		}
		if err != nil {
			// A failed lookup (an outage, or the client going away) is not
			// a failed check on the code, so the code is kept for a retry.
			return oauthError(e, logger, "error finding account for authorization code", err)
		}
		if authReq.SessionVersion != repo.SessionVersion {
			return rejectCode(invalidGrant("Session revoked"))
		}
		// The grant is valid: record the proof and assertion, and not earlier,
		// so failed requests cannot fill the replay caches. A refusal here
		// leaves the code unconsumed.
		if handled, err := s.recordTokenCredentials(e, proof, *authReq.Sub, client.Metadata.ClientID, clientAuth); handled {
			return err
		}
		// A client that has gone away by now keeps its code for a retry:
		// nothing has used it up yet. Once the consume starts, it runs to the
		// end whatever the client does (see consumeCode).
		if err := ctx.Err(); err != nil {
			return oauthError(e, logger, "client left before its code was used", err)
		}
		// Consume the code. Of concurrent exchanges that got this far, exactly
		// one deletes it; the others were a second use of the code, and revoke
		// any session already issued from it. From here failures must not
		// restore the code, including failure to persist the token.
		consumed, err := consumeCode()
		if err != nil {
			return oauthError(e, logger, "error consuming authorization request", err)
		}
		if !consumed {
			return oauthError(e, logger, "authorization code used twice", invalidGrant("Invalid code"))
		}
		// Not before the code is consumed: until then the client may retry.
		if c := authReq.Parameters.CodeChallenge; c != nil && !s.oauthProvider.UseCodeChallenge(*c) {
			return oauthError(e, logger, "code challenge used twice", invalidGrant("Code challenge already used"))
		}

		now := time.Now()
		eat := now.Add(constants.TokenMaxAge)
		id := oauth.GenerateTokenId()

		refreshToken := oauth.GenerateRefreshToken()

		requestedScope := authReq.Parameters.Scope
		expandedScope, err := s.issueScope(ctx, requestedScope, repo.Repo.Did)
		if err != nil {
			var unresolved *scopes.UnresolvedError
			if errors.As(err, &unresolved) {
				// The reference's code for this here, unlike at PAR.
				err = unresolvedLexicon(oautherr.InvalidRequest, unresolved.Nsid, err)
			}
			return oauthError(e, logger.With("client_id", logText(authReq.ClientId), "scope", logText(requestedScope)), "refusing to issue token: scope could not be resolved", err)
		}
		authReq.Parameters.Scope = expandedScope

		// The scope is not put in the access token: it is stored with the
		// token in the db, which is where the OAuth middleware reads it from.
		// Expanded `include:` scopes can run to several KB, which bloats every
		// request's Authorization header and breaks clients that index the
		// token. This matches the reference PDS's "stateful" token mode:
		// https://github.com/bluesky-social/atproto/blob/b4dac063aba56e4be8085d0da3888c7bc55e6102/packages/pds/src/context.ts#L498-L503
		accessClaims := jwt.MapClaims{
			"aud":       s.config.Did,
			"sub":       repo.Repo.Did,
			"iat":       now.Unix(),
			"exp":       eat.Unix(),
			"jti":       id,
			"client_id": authReq.ClientId,
		}

		if authReq.Parameters.DpopJkt != nil {
			accessClaims["cnf"] = map[string]string{"jkt": *authReq.Parameters.DpopJkt}
		}

		accessToken := jwt.NewWithClaims(jwt.SigningMethodES256, accessClaims)
		accessToken.Header["kid"] = s.publicKid
		accessString, err := accessToken.SignedString(s.privateKey)
		if err != nil {
			return oauthError(e, logger, "error signing token", err)
		}

		var revoked bool
		err = s.evtpersister.storeShared(ctx, sessionBytes+len(expandedScope), func(ctx context.Context, tx *db.DB) error {
			// Recheck and lock the account after scope resolution. Password reset
			// takes this same lock before removing sessions, so it cannot miss issuance.
			result := tx.Exec(ctx, `UPDATE repos SET session_version = session_version
				WHERE did = ? AND session_version = ?`, nil, *authReq.Sub, authReq.SessionVersion)
			if revoked = result.Error == nil && result.RowsAffected != 1; revoked || result.Error != nil {
				return result.Error
			}
			return tx.Create(ctx, &provider.OauthToken{
				ClientId:       authReq.ClientId,
				ClientAuth:     *clientAuth,
				Parameters:     authReq.Parameters,
				RequestedScope: requestedScope,
				ExpiresAt:      eat,
				DeviceId:       "",
				Sub:            repo.Repo.Did,
				SessionVersion: authReq.SessionVersion,
				Code:           *authReq.Code,
				Token:          accessString,
				RefreshToken:   refreshToken,
				Ip:             authReq.Ip,
			}, nil).Error
		})
		if err != nil {
			return oauthError(e, logger, "error creating token in db", err)
		}
		if revoked {
			return oauthError(e, logger, "session revoked during code exchange", invalidGrant("Session revoked"))
		}
		s.keepLexicons(ctx, repo.Repo.Did, requestedScope, expandedScope)

		tokenType := "Bearer"
		if authReq.Parameters.DpopJkt != nil {
			tokenType = "DPoP"
		}

		// An app granted space access needs the account's KEM key published.
		if grantsSpaceAccess(expandedScope) {
			if err := s.bumpSpacesMigration(ctx, repo.Repo.Did); err != nil {
				s.logger.Error("failed to prioritize space authorization", "did", repo.Repo.Did, "error", err)
			}
		}

		// The session always has a refresh token, as the column is unique
		// and not null, but a client without the grant isn't told: it would
		// be refused when used.
		if !slices.Contains(client.Metadata.GrantTypes, "refresh_token") {
			refreshToken = ""
		}

		return e.JSON(200, OauthTokenResponse{
			AccessToken:  accessString,
			RefreshToken: refreshToken,
			TokenType:    tokenType,
			Scope:        expandedScope,
			ExpiresIn:    int64(eat.Sub(time.Now()).Seconds()),
			Sub:          repo.Repo.Did,
		})
	}

	if req.GrantType == "refresh_token" {
		refreshHash := fmt.Sprintf("%x", sha256.Sum256([]byte(req.RefreshToken)))
		var oauthToken provider.OauthToken
		// token_hash is unique; a scalar subquery keeps both session lookups indexable.
		if err := s.db.Raw(ctx, `SELECT * FROM oauth_tokens WHERE refresh_token = ? OR id =
			(SELECT oauth_token_id FROM oauth_used_refresh_tokens WHERE token_hash = ?)`,
			nil, req.RefreshToken, refreshHash).Scan(&oauthToken).Error; err != nil {
			// The reference treats failure to consume a refresh token as invalid_grant.
			return oauthError(e, logger, "error finding oauth token by refresh token", oautherr.New(oautherr.InvalidGrant, "Invalid refresh token", err))
		}
		if oauthToken.ID == 0 {
			return oauthError(e, logger, "unknown refresh token", invalidGrant("%s", unknownRefreshToken(req.RefreshToken)))
		}
		// Once the session has been found, every failed refresh revokes it.
		// A disconnected caller must not cancel this security cleanup.
		rejectRefresh := func(refusal error) error {
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if err := s.db.Exec(cleanupCtx, "DELETE FROM oauth_tokens WHERE id = ?", nil, oauthToken.ID).Error; err != nil {
				return oauthError(e, logger, "error revoking failed refresh session", err)
			}
			return oauthError(e, logger, "refresh refused, session revoked", refusal)
		}
		if oauthToken.RefreshToken != req.RefreshToken {
			return rejectRefresh(invalidGrant("Refresh token replayed"))
		}
		repo, err := s.getRepoActorByDid(ctx, oauthToken.Sub)
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return rejectRefresh(invalidGrant("Account no longer exists"))
		}
		if err != nil {
			// An outage, or the client going away, says nothing about the
			// session, so it is kept. The reference reads the account with
			// the refresh token, before the step that revokes on failure.
			return oauthError(e, logger, "error finding actor for refresh token", err)
		}
		if oauthToken.SessionVersion != repo.SessionVersion {
			return rejectRefresh(invalidGrant("Session revoked"))
		}

		if client.Metadata.ClientID != oauthToken.ClientId {
			return rejectRefresh(invalidGrant("Token was not issued to this client"))
		}

		if !dpopJktMatches(oauthToken.Parameters.DpopJkt, proof) {
			return rejectRefresh(invalidGrant("DPoP proof does not match the expected JKT"))
		}

		if description, err := checkClientBinding(oauthToken.ClientAuth, *clientAuth); description != "" {
			return rejectRefresh(oautherr.New(oautherr.InvalidGrant, description, err))
		}

		// Apply the current client's lifetimes on upgrade and persist its
		// authenticated key with the rotated credentials below.
		oauthToken.ClientAuth = *clientAuth
		ageRes := oauth.GetSessionAgeFromToken(oauthToken)

		if ageRes.SessionExpired {
			return rejectRefresh(invalidGrant("Session expired"))
		}

		if ageRes.RefreshExpired {
			return rejectRefresh(invalidGrant("Refresh token expired"))
		}

		if client.Metadata.DpopBoundAccessTokens && oauthToken.Parameters.DpopJkt == nil {
			return rejectRefresh(invalidGrant("DPoP JKT is required for DPoP bound access tokens"))
		}
		// The refresh is valid: record the proof and assertion before issuing.
		// A replayed or unrecordable proof is refused without revoking the
		// session, as when the proof itself is rejected.
		if handled, err := s.recordTokenCredentials(e, proof, oauthToken.Sub, client.Metadata.ClientID, clientAuth); handled {
			return err
		}

		nextTokenId := oauth.GenerateTokenId()
		nextRefreshToken := oauth.GenerateRefreshToken()

		// Re-issue from the consented scope, not the scope last issued: the
		// reference re-resolves include: sets at refresh, so a republished set
		// takes effect, but only within its namespace authority.
		legacy := oauthToken.RequestedScope == ""
		if legacy {
			oauthToken.RequestedScope = legacyRequestedScope(oauthToken.Parameters.Scope)
		}
		expandedScope, err := s.issueScope(ctx, oauthToken.RequestedScope, oauthToken.Sub)
		if err != nil {
			// A set or space type that can't be resolved (one that was turned
			// into something else, or an outage while the last good one isn't
			// kept) must neither mint a narrower token nor end the session. The
			// reference answers a 500 here, forever if the set stays like
			// that. Instead re-issue the scope this session
			// was last issued: for a session with a stored consented scope it
			// was built under the namespace rules. A legacy session's previous
			// scope may predate those rules, so it gets a retryable
			// server_error with the refresh token unrotated.
			if legacy {
				return oauthError(e, logger, "refusing to refresh legacy token: scope could not be resolved", serverError("Unable to resolve the session's permissions; try again later", err))
			}
			s.logger.Warn("re-issuing previous scope: consented scope could not be resolved", "client_id", logText(oauthToken.ClientId), "scope", logText(oauthToken.RequestedScope), "error", err)
			metrics.OauthRefreshScopeFallbacks.Inc()
			// Edge case: until the set resolves again, the session keeps
			// grants the set may since have dropped. RequestedScope is left
			// as it is, so the first refresh after that recalculates them.
			// Only sessions with a stored RequestedScope get here, so this
			// can't happen until a session issued or refreshed by this code
			// is refreshed.
			expandedScope = oauthToken.Parameters.Scope
		}
		oauthToken.Parameters.Scope = expandedScope

		now := time.Now()
		eat := now.Add(constants.TokenMaxAge)
		// See the authorization_code grant: scope lives in the db, not the token.
		accessClaims := jwt.MapClaims{
			"aud":       s.config.Did,
			"sub":       oauthToken.Sub,
			"iat":       now.Unix(),
			"exp":       eat.Unix(),
			"jti":       nextTokenId,
			"client_id": oauthToken.ClientId,
		}

		if oauthToken.Parameters.DpopJkt != nil {
			accessClaims["cnf"] = map[string]string{"jkt": *oauthToken.Parameters.DpopJkt}
		}

		accessToken := jwt.NewWithClaims(jwt.SigningMethodES256, accessClaims)
		accessToken.Header["kid"] = s.publicKid
		accessString, err := accessToken.SignedString(s.privateKey)
		if err != nil {
			return rejectRefresh(serverError("Unable to sign token", err))
		}

		sessionLifetime, refreshLifetime := oauth.GetSessionLifetimes(oauthToken)
		checkedAt := time.Now()
		storedAuth, err := provider.StoredJSON(oauthToken.ClientAuth)
		if err != nil {
			return rejectRefresh(serverError("Unable to store client authentication", err))
		}
		storedParams, err := provider.StoredJSON(oauthToken.Parameters)
		if err != nil {
			return rejectRefresh(serverError("Unable to store session parameters", err))
		}
		rotated := false
		err = s.evtpersister.storeShared(ctx, len(storedAuth)+len(storedParams)+len(accessString), func(ctx context.Context, tx *db.DB) error {
			// A token that was used or revoked meanwhile changes nothing here, and isn't
			// an error: others are stored in the same transaction.
			changed, err := tx.Do(ctx, `UPDATE oauth_tokens
				SET token = ?, refresh_token = ?, expires_at = ?, updated_at = ?, parameters = ?, client_auth = ?, requested_scope = ?
				WHERE refresh_token = ? AND created_at >= ? AND updated_at >= ?
				AND EXISTS (SELECT 1 FROM repos WHERE did = ? AND session_version = ?)`,
				accessString, nextRefreshToken, eat, now, storedParams, storedAuth, oauthToken.RequestedScope, req.RefreshToken,
				checkedAt.Add(-sessionLifetime), checkedAt.Add(-refreshLifetime), oauthToken.Sub, oauthToken.SessionVersion)
			if rotated = changed == 1; err != nil || !rotated {
				return err
			}
			// Record the superseded token with the rotation, so new
			// credentials are never issued without replay detection.
			_, err = tx.Do(ctx, "INSERT INTO oauth_used_refresh_tokens (token_hash, oauth_token_id) VALUES (?, ?)", refreshHash, oauthToken.ID)
			return err
		})
		if err != nil {
			return rejectRefresh(serverError("Unable to rotate token", err))
		}
		if !rotated {
			return rejectRefresh(invalidGrant("Invalid refresh token"))
		}
		s.keepLexicons(ctx, oauthToken.Sub, oauthToken.RequestedScope, expandedScope)

		// prob not needed
		tokenType := "Bearer"
		if oauthToken.Parameters.DpopJkt != nil {
			tokenType = "DPoP"
		}

		return e.JSON(200, OauthTokenResponse{
			AccessToken:  accessString,
			RefreshToken: nextRefreshToken,
			TokenType:    tokenType,
			Scope:        expandedScope,
			ExpiresIn:    int64(eat.Sub(time.Now()).Seconds()),
			Sub:          oauthToken.Sub,
		})
	}

	return oauthError(e, logger, "grant type not handled", fmt.Errorf("grant type %q", req.GrantType))
}

// consumeAuthorizationCode deletes the authorization request holding code and
// reports whether this call deleted it. The delete is the one step that uses
// a code up, so of concurrent callers at most one sees consumed. A code that
// is already gone has been used before: like the reference, which revokes
// the session issued from a code presented again, this revokes any session
// issued from it (RFC 6749 §4.1.2).
//
// The session itself is stored later, and not together with this: the code has
// to be gone while its scopes are resolved, so that another request with it
// finds no session to revoke yet.
func (s *Server) consumeAuthorizationCode(ctx context.Context, code string) (consumed bool, err error) {
	err = s.evtpersister.storeStatements(ctx, 0, func(ctx context.Context, tx *db.DB) error {
		result := tx.Exec(ctx, "DELETE FROM oauth_authorization_requests WHERE code = ?", nil, code)
		if consumed = result.RowsAffected > 0; consumed || result.Error != nil {
			return result.Error
		}
		if err := tx.Exec(ctx, "DELETE FROM oauth_tokens WHERE code = ?", nil, code).Error; err != nil {
			return fmt.Errorf("revoking sessions issued from a reused code: %w", err)
		}
		return nil
	})
	return consumed, err
}

// legacyRequestedScope derives a consented scope for a session issued before
// RequestedScope was stored. Such a session keeps only its issued scope: the
// request plus whatever its include: sets expanded to, back when expansion
// ignored the sets' namespace authority. The request itself is gone (the
// authorization request row is deleted at code exchange), and nothing else
// can tell a repo: or rpc: grant the user approved directly from one an
// over-broad set injected; client metadata can't, as the client controls it.
// So a session with an include: scope keeps no repo: or rpc: grant of its
// own: its include: scopes are re-expanded under the namespace rules, and its
// other scopes are kept. Space grants are kept, since their expansion always
// applied the authority rule. A session without include: was never expanded,
// so its issued scope is its request.
func legacyRequestedScope(issued string) string {
	fields := strings.Fields(issued)
	if !slices.ContainsFunc(fields, func(raw string) bool { return scopeResource(raw) == scopes.ResourceInclude }) {
		return issued
	}
	var out []string
	for _, raw := range fields {
		if r := scopeResource(raw); r == scopes.ResourceRepo || r == scopes.ResourceRPC {
			continue
		}
		out = append(out, raw)
	}
	return strings.Join(out, " ")
}

// scopeResource is the resource name a scope string starts with.
func scopeResource(raw string) string {
	resource, _, _ := strings.Cut(raw, "?")
	resource, _, _ = strings.Cut(resource, ":")
	return resource
}

// expandScopes is issueScope for display, as on the consent screen: the
// include: scopes stay, so the screen can name the sets, and what can't be
// resolved is left as it is instead of failing.
func (s *Server) expandScopes(ctx context.Context, rawScope, userDid string) string {
	issued, _ := s.issueScope(ctx, rawScope, userDid)
	var out []string
	for _, raw := range strings.Fields(rawScope) {
		if scopeResource(raw) == scopes.ResourceInclude {
			out = append(out, raw)
		}
	}
	for _, raw := range strings.Fields(issued) {
		if !slices.Contains(out, raw) {
			out = append(out, raw)
		}
	}
	return strings.Join(out, " ")
}

// issueScope turns the scope a client requested into the one a token is
// issued, as the reference's buildTokenScope does: it replaces each include:
// scope with the permissions its set may grant under the set's namespace
// authority (see scopes.IncludedScopes), and puts those first. With no
// resolver, include: scopes are left unexpanded; scopes that don't parse
// pass through as they are. Space
// grants are then finished for userDid: bare
// space:<type> grants gain the type's declared collections, and a "self"
// authority resolves to the user.
//
// An error means an include: set (or its space permissions) could not be
// resolved, or a bare space:<type> grant names a type whose declaration
// can't be resolved. The returned scope is still usable for display, but a
// token must not be minted from it: it would carry no write targets, a
// narrower grant than the user consented to.
func (s *Server) issueScope(ctx context.Context, rawScope, userDid string) (string, error) {
	if s.scopeResolver == nil {
		return s.finishSpaceScopes(ctx, strings.Fields(rawScope), userDid)
	}
	var included, out []string
	var resolveErr error
	for _, raw := range strings.Fields(rawScope) {
		// A token that doesn't parse (say, an include: an older parser
		// accepted) passes through unexpanded, as the reference's
		// buildTokenScope passes it through, without costing the rest
		// of the scope its expansion.
		sc, err := scopes.Parse(raw)
		if err != nil || sc.Resource != scopes.ResourceInclude {
			out = append(out, raw)
			continue
		}
		ps, err := s.scopeResolver.ResolvePermissionSet(ctx, sc.Nsid)
		if err == nil && ps == nil {
			err = errors.New("empty permission set")
		}
		if err != nil {
			// Issuing without the set would mint a narrower grant than
			// the user consented to.
			if resolveErr == nil {
				resolveErr = &scopes.UnresolvedError{Nsid: sc.Nsid, Err: err}
			}
			continue
		}
		// Only what the set may grant under its own namespace authority,
		// as the reference's IncludeScope decides.
		included = append(included, scopes.IncludedScopes(sc, ps)...)
		// Space permissions, which indigo's permission-set schema doesn't
		// model, resolve separately.
		if sr, ok := s.scopeResolver.(scopes.SpacePermissionSetResolver); ok {
			perms, err := sr.ResolveSpacePermissions(ctx, sc.Nsid)
			if err != nil && resolveErr == nil {
				resolveErr = &scopes.UnresolvedError{Nsid: sc.Nsid, Err: err}
			}
			for _, p := range perms {
				included = append(included, p.String())
			}
		}
	}
	scope, err := s.finishSpaceScopes(ctx, append(included, out...), userDid)
	if resolveErr != nil {
		return scope, resolveErr
	}
	return scope, err
}

// finishSpaceScopes materializes declared collections into bare space:
// grants, resolves "self" authorities to the user, and drops duplicates.
func (s *Server) finishSpaceScopes(ctx context.Context, grants []string, userDid string) (string, error) {
	grants, err := scopes.ExpandSpaceCollections(ctx, s.spaceTypeResolver(), grants)
	seen := make(map[string]bool, len(grants))
	out := make([]string, 0, len(grants))
	for _, g := range grants {
		if p := scopes.ParseSpacePermission(g); p != nil && p.IsSelfAuthority() && userDid != "" {
			g = p.WithResolvedAuthority(userDid).String()
		}
		if !seen[g] {
			seen[g] = true
			out = append(out, g)
		}
	}
	return strings.Join(out, " "), err
}

// spaceTypeResolver resolves space type declarations for bare space: grants.
func (s *Server) spaceTypeResolver() scopes.SpaceTypeResolver {
	if s.spaceTypes != nil {
		return s.spaceTypes
	}
	r, _ := s.scopeResolver.(scopes.SpaceTypeResolver)
	return r
}

// verifyPKCE checks a PKCE code_verifier against the stored code_challenge.
// Only S256 is supported, as atproto OAuth requires: a "plain" challenge is
// the verifier itself. Returns a non-nil error describing the failure, or nil
// when the verifier satisfies the challenge.
func verifyPKCE(challenge, method, verifier string) error {
	switch method {
	case "S256":
		expected, err := base64.RawURLEncoding.DecodeString(challenge)
		if err != nil {
			return fmt.Errorf("invalid code_challenge: %w", err)
		}
		sum := sha256.Sum256([]byte(verifier))
		if !bytes.Equal(expected, sum[:]) {
			return errors.New("invalid code_verifier")
		}
	default:
		return fmt.Errorf("unsupported code_challenge_method %s", method)
	}
	return nil
}

// dpopJktMatches reports whether a stored token's DPoP confirmation key is
// satisfied by the presented proof. A token that is not DPoP-bound (tokenJkt
// nil) is not constrained here; a DPoP-bound token requires a proof whose JKT
// matches. Both operands are nilable, so callers must not dereference directly.
func dpopJktMatches(tokenJkt *string, proof *dpop.Proof) bool {
	if tokenJkt == nil {
		return true
	}
	return proof != nil && *tokenJkt == proof.JKT
}
