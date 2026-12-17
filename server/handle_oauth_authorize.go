package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/oauth"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/labstack/echo-contrib/session"
	"github.com/labstack/echo/v4"
)

// errUnknownAuthorizationRequest is returned for a request_uri that isn't
// valid or names no request.
var errUnknownAuthorizationRequest = errors.New("unknown request_uri")

func (s *Server) findAuthorizationRequest(ctx context.Context, requestURI string) (*provider.OauthAuthorizationRequest, error) {
	id, err := oauth.DecodeRequestUri(requestURI)
	if err != nil {
		return nil, errUnknownAuthorizationRequest
	}
	var req provider.OauthAuthorizationRequest
	if err := s.db.Raw(ctx, "SELECT * FROM oauth_authorization_requests WHERE request_id = ?", nil, id).Scan(&req).Error; err != nil {
		return nil, err
	}
	if req.RequestId == "" {
		return nil, errUnknownAuthorizationRequest
	}
	return &req, nil
}

// authorizeFailed shows the user that a request can't go on, for failures
// that can't be reported to the client. err is only logged: it can be a
// database error.
func (s *Server) authorizeFailed(e echo.Context, logger *slog.Logger, msg string, err error) error {
	if errors.Is(err, errUnknownAuthorizationRequest) {
		return s.renderMessage(e, http.StatusBadRequest, "Sign-in request not found", "This sign-in request doesn't exist or has already been used. Go back to the app and start again.")
	}
	logger.Error(msg, "error", err)
	return s.renderMessage(e, http.StatusInternalServerError, "Something went wrong", "Please try again in a few minutes.")
}

const requestAlreadyAuthorized = "This request was already authorized"

// oauthDeviceCookie names the cookie by which the authorize endpoint knows a
// browser again. It is not the account session: that one goes away when the
// user signs out, which they may do to change accounts half-way.
const oauthDeviceCookie = "oauth_device"

// oauthDevice returns the id of the browser, or "" if it has none yet.
func oauthDevice(e echo.Context) string {
	if c, err := e.Cookie(oauthDeviceCookie); err == nil && strings.HasPrefix(c.Value, constants.DeviceIdPrefix) {
		return c.Value
	}
	return ""
}

func (s *Server) newOauthDevice(e echo.Context) string {
	id := oauth.GenerateDeviceId()
	e.SetCookie(&http.Cookie{
		Name:     oauthDeviceCookie,
		Value:    id,
		Path:     "/oauth/authorize",
		HttpOnly: true,
		Secure:   s.config.Version != "dev",
		SameSite: http.SameSiteLaxMode,
	})
	return id
}

const requestFromAnotherDevice = "This request was initiated from another device"

// authorizationRefusal says why the user can't continue with a request, or
// "". clientID is nil if the browser didn't name one. A request without a
// device hasn't been opened, or was before requests were bound to one.
func authorizationRefusal(req *provider.OauthAuthorizationRequest, clientID *string, device string) string {
	switch {
	case req.Sub != nil || req.Code != nil:
		return requestAlreadyAuthorized
	case time.Now().After(req.ExpiresAt):
		return "This request has expired"
	case clientID != nil && *clientID != req.ClientId:
		return "This request was initiated for another client"
	case req.DeviceId != nil && *req.DeviceId != device:
		return requestFromAnotherDevice
	default:
		return ""
	}
}

// denyAuthorization ends a request by telling the client that access was
// denied, and why. The reference also deletes a request that was already
// authorized. Keep that one: its code may be on its way to the client, and the
// user may only have reloaded the page.
func (s *Server) denyAuthorization(e echo.Context, logger *slog.Logger, req *provider.OauthAuthorizationRequest, description string) error {
	if description != requestAlreadyAuthorized {
		if err := s.db.Exec(e.Request().Context(), "DELETE FROM oauth_authorization_requests WHERE request_id = ?", nil, req.RequestId).Error; err != nil {
			logger.Error("deleting refused authorization request", "error", err)
		}
	}
	return s.sendToClient(e, &req.Parameters, accessDenied(description))
}

func accessDenied(description string) url.Values {
	return url.Values{"error": {"access_denied"}, "error_description": {description}}
}

func (s *Server) handleOauthAuthorizeGet(e echo.Context) error {
	ctx := e.Request().Context()

	logger := s.logger.With("name", "handleOauthAuthorizeGet")
	queryParams := e.QueryParams().Encode()

	requestURI := e.QueryParam("request_uri")
	if requestURI == "" {
		// render page for logged out dev
		if s.config.Version == "dev" && e.QueryParam("client_id") == "" {
			return e.Render(200, "authorize.html", map[string]any{
				"Scopes":       []string{"atproto", "transition:generic"},
				"Permissions":  describeScopes("atproto transition:generic"),
				"AppName":      "DEV MODE AUTHORIZATION PAGE",
				"Handle":       "paula.cocoon.social",
				"RequestUri":   "",
				"QueryParams":  queryParams,
				"SigninURL":    "/account/signin?" + queryParams,
				"SignoutURL":   "/account/signout?" + queryParams,
				"Accounts":     []string{},
				"ActiveDid":    "",
				"HasLoginHint": false,
			})
		}

		// The server metadata sets require_pushed_authorization_requests, so,
		// as RFC 9126 §4 and the reference require, refuse any request that
		// does not carry a request_uri from the PAR endpoint. Accepting
		// parameters here would also store an authorization request for every
		// unauthenticated GET. Not redirected: redirect_uri is unvalidated.
		return e.JSON(400, map[string]string{
			"error":             "invalid_request",
			"error_description": "Pushed authorization request required",
		})
	}

	clientId := e.QueryParam("client_id")
	if clientId == "" {
		return s.renderMessage(e, http.StatusBadRequest, "Sign-in request incomplete", "The app didn't say who it is (client_id is missing). Go back to the app and start again.")
	}
	req, err := s.findAuthorizationRequest(ctx, requestURI)
	if err != nil {
		return s.authorizeFailed(e, logger, "finding authorization request", err)
	}
	device := oauthDevice(e)
	if refusal := authorizationRefusal(req, &clientId, device); refusal != "" {
		return s.denyAuthorization(e, logger, req, refusal)
	}
	if device == "" {
		device = s.newOauthDevice(e)
	}
	// The browser that opens a request first is the only one that can answer
	// it, so that nobody can have another person finish a sign-in they began.
	// The request stays valid while someone is working through sign-in and
	// consent, however long a second factor takes.
	res := s.db.Exec(ctx, "UPDATE oauth_authorization_requests SET device_id = ?, expires_at = ? WHERE request_id = ? AND sub IS NULL AND (device_id IS NULL OR device_id = ?)", nil, device, time.Now().Add(constants.ParExpiresIn), req.RequestId, device)
	if res.Error != nil {
		return s.authorizeFailed(e, logger, "binding authorization request to the browser", res.Error)
	}
	if res.RowsAffected == 0 { // another browser came first just now
		return s.sendToClient(e, &req.Parameters, accessDenied(requestFromAnotherDevice))
	}

	client, err := s.oauthProvider.ClientManager.GetClient(ctx, req.ClientId)
	if err != nil {
		logger.Warn("getting the client of an authorization request", "client_id", req.ClientId, "error", err)
		return s.renderMessage(e, http.StatusBadRequest, "Can't identify the app", "The app at "+clientHost(req.ClientId)+" didn't describe itself as it should. Go back to it and start again.")
	}

	sess, err := session.Get(s.config.SessionCookieKey, e)
	if err != nil {
		return s.authorizeFailed(e, logger, "reading browser session", err)
	}

	hasLoginHint := req.Parameters.LoginHint != nil && *req.Parameters.LoginHint != ""
	if hasLoginHint {
		did, err := s.resolveLoginHintToDid(ctx, *req.Parameters.LoginHint)
		if err != nil || !slices.Contains(getSessionDids(sess), did) {
			return e.Redirect(303, "/account/signin?"+e.QueryParams().Encode())
		}

		setActiveSessionDid(sess, did)
		s.applyAccountSessionOptions(sess, int(AccountSessionMaxAge.Seconds()))
		if err := sess.Save(e.Request(), e.Response()); err != nil {
			return s.authorizeFailed(e, logger, "saving browser session", err)
		}
	}

	repo, _, accounts, err := s.getSessionRepoAndAccountsFromSessionOrErr(e, ctx, sess)
	if err != nil {
		if !errors.Is(err, ErrSessionUnauthenticated) {
			return s.authorizeFailed(e, logger, "reading signed-in accounts", err)
		}
		return e.Redirect(303, "/account/signin?"+e.QueryParams().Encode())
	}

	appName := strings.TrimSpace(client.Metadata.ClientName)
	if appName == "" {
		appName = clientHost(client.Metadata.ClientID)
	}

	consentScopes, permissions := s.consentScopes(ctx, req.Parameters.Scope, repo.Repo.Did)
	data := map[string]any{
		"Scopes":       consentScopes,
		"Permissions":  permissions,
		"AppName":      appName,
		"AppHost":      clientHost(client.Metadata.ClientID),
		"AppURI":       safeClientURI(client.Metadata.ClientURI),
		"RequestUri":   requestURI,
		"QueryParams":  queryParams,
		"SigninURL":    "/account/signin?" + queryParams,
		"SignoutURL":   "/account/signout?" + queryParams,
		"Handle":       repo.Actor.Handle,
		"Accounts":     accounts,
		"ActiveDid":    repo.Repo.Did,
		"HasLoginHint": hasLoginHint,
		"Hostname":     s.config.Hostname,
	}

	return e.Render(200, "authorize.html", data)
}

type OauthAuthorizePostRequest struct {
	RequestUri    string `form:"request_uri"`
	AcceptOrRejct string `form:"accept_or_reject"`
}

func (s *Server) handleOauthAuthorizePost(e echo.Context) error {
	// SameSite cookies alone do not protect against a sibling subdomain.
	// Check before accepting OR rejecting, and before touching the request.
	if !s.isSameOriginRequest(e) {
		return e.JSON(http.StatusForbidden, map[string]string{"error": "Forbidden"})
	}

	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleOauthAuthorizePost")

	var req OauthAuthorizePostRequest
	if err := e.Bind(&req); err != nil {
		logger.Error("error binding authorize post request", "error", err)
		return helpers.InputError(e, nil)
	}

	authReq, err := s.findAuthorizationRequest(ctx, req.RequestUri)
	if err != nil {
		return s.authorizeFailed(e, logger, "finding authorization request", err)
	}
	if refusal := authorizationRefusal(authReq, nil, oauthDevice(e)); refusal != "" {
		return s.denyAuthorization(e, logger, authReq, refusal)
	}
	if req.AcceptOrRejct == "reject" {
		return s.denyAuthorization(e, logger, authReq, "The user rejected the request")
	}

	repo, _, err := s.getSessionRepoOrErr(e)
	if err != nil {
		if !errors.Is(err, ErrSessionUnauthenticated) {
			return s.authorizeFailed(e, logger, "reading signed-in account", err)
		}
		// Keep the OAuth request so signing in again returns to it.
		q := url.Values{"client_id": {authReq.ClientId}, "request_uri": {req.RequestUri}}
		return e.Redirect(303, "/account/signin?"+q.Encode())
	}

	if repo.Repo.Deactivated {
		return s.denyAuthorization(e, logger, authReq, "This account has been deactivated")
	}

	code := oauth.GenerateCode()

	// Only the first accept wins, even if the form is submitted twice.
	// Start the code's exchange window at consent, not at request creation.
	res := s.db.Exec(ctx, "UPDATE oauth_authorization_requests SET sub = ?, session_version = ?, code = ?, accepted = ?, ip = ?, expires_at = ? WHERE request_id = ? AND sub IS NULL AND code IS NULL", nil, repo.Repo.Did, repo.SessionVersion, code, true, e.RealIP(), time.Now().Add(constants.AuthorizationInactivityTimeout), authReq.RequestId)
	if res.Error != nil {
		return s.authorizeFailed(e, logger, "updating authorization request", res.Error)
	}
	if res.RowsAffected == 0 {
		return s.denyAuthorization(e, logger, authReq, requestAlreadyAuthorized)
	}

	return s.sendToClient(e, &authReq.Parameters, url.Values{"code": {code}})
}
