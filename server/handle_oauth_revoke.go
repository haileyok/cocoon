package server

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"

	"github.com/haileyok/cocoon/oauth/client"
	"github.com/haileyok/cocoon/oauth/dpop"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/labstack/echo/v4"
)

// handleOauthRevoke implements RFC 7009 token revocation: it ends the session
// that the token belongs to. As RFC 7009 §2.2 asks, a token that is unknown,
// or not the client's to revoke, is answered like one that was revoked. Only a
// request that can't be read is an error.
func (s *Server) handleOauthRevoke(e echo.Context) error {
	logger := s.logger.With("name", "handleOauthRevoke")
	s.setOauthResponseHeaders(e)

	params, err := readOauthParams(e.Request())
	if err != nil {
		return oauthError(e, logger, "unreadable revocation request", err)
	}
	credentials, err := readClientCredentials(params)
	if err != nil {
		return oauthError(e, logger, "revocation request without client credentials", invalidRequest("%s", err))
	}
	c := &oauthParamCheck{params: params}
	token := c.required("token", minLength(1))
	if len(c.issues) > 0 {
		// The reference's schema takes an access or a refresh token, so it
		// reports on both.
		return oauthError(e, logger, "invalid revocation request", invalidRequest("Invalid request payload: %s, or %s", c, c))
	}

	if err := s.revokeOauthSession(e, logger, credentials, token); err != nil {
		return oauthError(e, logger, "error revoking token", err)
	}
	return e.JSON(200, struct{}{})
}

// revokeOauthSession ends the session of token, which can be its access token,
// its refresh token, a refresh token it has rotated, or the code it was issued
// from. A client that signs out may hold an old token: the answer to its last
// refresh can have been lost.
func (s *Server) revokeOauthSession(e echo.Context, logger *slog.Logger, credentials provider.AuthenticateClientRequestBase, token string) error {
	ctx := e.Request().Context()

	// Revocation must not hard-fail on a missing or malformed DPoP proof: a
	// public client may not be able to present a usable one here, and
	// refusing would leave the session alive. The proof's jti is deliberately
	// not recorded, as replaying one grants nothing.
	proof, err := s.oauthProvider.DpopManager.CheckProof(e.Request().Method, e.Request().URL.String(), e.Request().Header, nil)
	if err != nil {
		if !errors.Is(err, dpop.ErrUseDpopNonce) {
			logger.Warn("ignoring dpop proof error during revocation", "error", err)
		}
		proof = nil
	}

	_, clientAuth, authErr := s.oauthProvider.AuthenticateClient(ctx, credentials, proof, &provider.AuthenticateClientOptions{
		AllowMissingDpopProof: true,
	})
	if authErr != nil {
		logger.Warn("could not authenticate client during revocation", "client_id", logText(credentials.ClientID), "error", authErr)
	}

	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(token)))
	var session provider.OauthToken
	if err := s.db.Raw(ctx, `SELECT * FROM oauth_tokens WHERE token = ? OR refresh_token = ? OR code = ? OR id =
		(SELECT oauth_token_id FROM oauth_used_refresh_tokens WHERE token_hash = ?)`,
		nil, token, token, token, hash).Scan(&session).Error; err != nil {
		return err
	}
	if session.ID == 0 {
		return nil
	}
	if authErr != nil {
		clientAuth = nil
	}
	if err := checkRevocation(&session, credentials.ClientID, clientAuth, proof); err != nil {
		if errors.Is(authErr, client.ErrFetchLimit) {
			return authErr // rather than let the client think that it is signed out
		}
		logger.Warn("token not revoked", "client_id", logText(credentials.ClientID), "error", err)
		return nil
	}
	return s.db.Exec(ctx, "DELETE FROM oauth_tokens WHERE id = ?", nil, session.ID).Error
}

// checkRevocation checks that a session is the client's to revoke. clientAuth
// is nil if the client didn't authenticate. A confidential client must, with
// the key the session is bound to. A public client has no credentials, so for
// its sessions holding the token is what counts, and signing out still works
// while the client's metadata can't be fetched.
func checkRevocation(session *provider.OauthToken, clientID string, clientAuth *provider.ClientAuth, proof *dpop.Proof) error {
	if session.ClientId != clientID {
		return errors.New("token was not issued to this client")
	}
	if proof != nil && !dpopJktMatches(session.Parameters.DpopJkt, proof) {
		return errors.New("dpop proof is by another key than the session's")
	}
	if session.ClientAuth.Method == "" || session.ClientAuth.Method == "none" {
		return nil
	}
	if clientAuth == nil {
		return errors.New("client did not authenticate")
	}
	return session.ClientAuth.ValidateBinding(*clientAuth)
}
