package server

import (
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/oauth"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/dpop"
	"github.com/haileyok/cocoon/oauth/oautherr"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/labstack/echo/v4"
)

type OauthParResponse struct {
	ExpiresIn  int64  `json:"expires_in"`
	RequestURI string `json:"request_uri"`
}

// addAuthorizationRequestSQL adds the request that PAR accepted. gorm's Create would
// build the statement while other writes wait.
const addAuthorizationRequestSQL = "INSERT INTO oauth_authorization_requests " +
	"(created_at, updated_at, client_id, client_auth, parameters, expires_at, session_version, ip, request_id) " +
	"VALUES (?, ?, ?, ?, ?, ?, 0, '', ?)"

func (s *Server) handleOauthPar(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleOauthPar")
	s.setOauthResponseHeaders(e)

	params, err := readOauthParams(e.Request())
	if err != nil {
		return oauthError(e, logger, "unreadable par request", err)
	}
	credentials, err := readClientCredentials(params)
	if err != nil {
		return oauthError(e, logger, "par request without client credentials", oautherr.New(oautherr.InvalidClient, err.Error(), nil))
	}
	requested, err := readAuthorizationParams(params, credentials)
	if err != nil {
		return oauthError(e, logger, "invalid par request", err)
	}
	parRequest := requested.ParRequest

	// TODO: this seems wrong. should be a way to get the entire request url i believe, but this will work for now
	dpopProof, err := s.oauthProvider.DpopManager.CheckProof(e.Request().Method, "https://"+s.config.Hostname+e.Request().URL.String(), e.Request().Header, nil)
	if err != nil {
		return oauthError(e, logger, "invalid dpop proof", err)
	}

	client, clientAuth, err := s.oauthProvider.AuthenticateClient(e.Request().Context(), parRequest.AuthenticateClientRequestBase, dpopProof, &provider.AuthenticateClientOptions{
		// rfc9449
		// https://github.com/bluesky-social/atproto/blob/main/packages/oauth/oauth-provider/src/oauth-provider.ts#L473
		AllowMissingDpopProof: true,
	})
	if err != nil {
		logger.Error("error authenticating client", "client_id", logText(parRequest.ClientID), "error", err)
		return oautherr.Respond(e, err)
	}

	hasKey := clientAuth.Method != "none"
	if !hasKey && !s.oauthLimits.allow(parPublicLimit, "par", e.RealIP(), s.limitNow()) {
		return oauthLimited(e)
	}

	if requested.DpopJkt == nil {
		if client.Metadata.DpopBoundAccessTokens {
			if dpopProof == nil {
				// RFC 9449§10.1 when PAR and DPoP are used together, the
				// client must provide either a dpop_jkt parameter or a DPoP proof
				// header.
				// n.b. The reference PDS implementation is lenient to this
				// behaviour currently but it's stated as deprecated.
				// https://atproto.com/blog/oauth-improvements#deprecation-notice
				return oauthError(e, logger, "no dpop_jkt and no dpop proof", dpop.ErrNonceRequired)
			}
			requested.DpopJkt = to.StringPtr(dpopProof.JKT)
		}
	} else {
		if !client.Metadata.DpopBoundAccessTokens {
			return oauthError(e, logger, "dpop_jkt from an unbound client", invalidRequest("DPoP bound access tokens are not enabled for this client"))
		}
		if dpopProof != nil && dpopProof.JKT != *requested.DpopJkt {
			return oauthError(e, logger, "dpop_jkt names another key than the proof's", dpop.ErrInvalidKeyBinding)
		}
	}

	authParams, err := checkAuthorizationRequest(client, hasKey, requested)
	if err != nil {
		return oauthError(e, logger, "par request refused", err)
	}
	if err := s.validateRequestedScopes(ctx, authParams.Scope); err != nil {
		return oauthError(e, logger, "requested scope can't be resolved", err)
	}

	// Record the proof and assertion only now that the client is
	// authenticated and the request valid, so failed requests cannot fill
	// the replay caches.
	if handled, err := s.recordParCredentials(e, dpopProof, client.Metadata.ClientID, clientAuth); handled {
		return err
	}

	eat := time.Now().Add(constants.ParExpiresIn)
	id := oauth.GenerateRequestId()

	// As JSON now, and not while other writes wait.
	storedAuth, err := provider.StoredJSON(clientAuth)
	if err != nil {
		return oauthError(e, logger, "error storing client authentication", err)
	}
	storedParams, err := provider.StoredJSON(authParams)
	if err != nil {
		return oauthError(e, logger, "error storing authorization parameters", err)
	}
	// Not before the assertion is known to be new, or anyone who saw one could use up
	// the app's share.
	if !s.oauthLimits.allowStored(client.Metadata.ClientID, hasKey, len(client.Metadata.ClientID)+len(storedAuth)+len(storedParams), e.RealIP(), s.limitNow()) {
		return oauthLimited(e)
	}
	now := time.Now()
	if err := s.evtpersister.storeStatement(ctx, addAuthorizationRequestSQL, now, now, client.Metadata.ClientID, storedAuth, storedParams, eat, id); err != nil {
		return oauthError(e, logger, "error creating auth request in db", err)
	}
	s.authorizationRequestExpires(eat)

	uri := oauth.EncodeRequestUri(id)

	return e.JSON(201, OauthParResponse{
		ExpiresIn:  int64(constants.ParExpiresIn.Seconds()),
		RequestURI: uri,
	})
}
