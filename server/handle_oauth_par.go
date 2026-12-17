package server

import (
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/helpers"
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
		logger.Error("error authenticating client", "client_id", parRequest.ClientID, "error", err)
		return helpers.InputError(e, to.StringPtr(err.Error()))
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

	authParams, err := checkAuthorizationRequest(client, clientAuth.Method != "none", requested)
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

	authRequest := &provider.OauthAuthorizationRequest{
		RequestId:  id,
		ClientId:   client.Metadata.ClientID,
		ClientAuth: *clientAuth,
		Parameters: *authParams,
		ExpiresAt:  eat,
	}

	if err := s.db.Create(ctx, authRequest, nil).Error; err != nil {
		return oauthError(e, logger, "error creating auth request in db", err)
	}

	uri := oauth.EncodeRequestUri(id)

	return e.JSON(201, OauthParResponse{
		ExpiresIn:  int64(constants.ParExpiresIn.Seconds()),
		RequestURI: uri,
	})
}
