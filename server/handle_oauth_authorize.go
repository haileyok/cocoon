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
	"github.com/haileyok/cocoon/models"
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
// denied, and why.
func (s *Server) denyAuthorization(e echo.Context, logger *slog.Logger, req *provider.OauthAuthorizationRequest, description string) error {
	return s.endAuthorization(e, logger, req, "access_denied", description)
}

// endAuthorization deletes a request and tells the client why. The reference
// also deletes a request that was already authorized. Keep that one: its code
// may be on its way to the client, and the user may only have reloaded the
// page.
func (s *Server) endAuthorization(e echo.Context, logger *slog.Logger, req *provider.OauthAuthorizationRequest, code, description string) error {
	if description != requestAlreadyAuthorized {
		if err := s.db.Exec(e.Request().Context(), "DELETE FROM oauth_authorization_requests WHERE request_id = ?", nil, req.RequestId).Error; err != nil {
			logger.Error("deleting refused authorization request", "error", err)
		}
	}
	return s.sendToClient(e, &req.Parameters, url.Values{"error": {code}, "error_description": {description}})
}

// accountPrompts are the values of prompt with which a client asks that the
// user sign in or choose an account, even if one is signed in already. Cocoon
// has no page to create an account, so for "create" the user signs in too.
var accountPrompts = []string{"login", "select_account", "create"}

// promptedParam is added to the authorize page's address once the user has
// been asked, which the sign-in pages then send them back to. Anyone can add
// it, so it doesn't count for "login": see canContinueAs.
const promptedParam = "prompted"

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
	if time.Since(req.CreatedAt) > renewedFreely && !s.oauthLimits.allowRenewal(e.RealIP(), s.limitNow()) {
		e.Response().Header().Set("Retry-After", "60")
		return s.renderMessage(e, http.StatusTooManyRequests, "Too many sign-ins", "There were too many sign-ins from your network. Please try again in a few minutes.")
	}
	if device == "" {
		device = s.newOauthDevice(e)
	}
	// The browser that opens a request first is the only one that can answer
	// it, so that nobody can have another person finish a sign-in they began.
	// The request stays valid while someone is working through sign-in and
	// consent, however long a second factor takes.
	expires := time.Now().Add(constants.ParExpiresIn)
	res := s.db.Exec(ctx, "UPDATE oauth_authorization_requests SET device_id = ?, expires_at = ? WHERE request_id = ? AND sub IS NULL AND (device_id IS NULL OR device_id = ?)", nil, device, expires, req.RequestId, device)
	if res.Error != nil {
		return s.authorizeFailed(e, logger, "binding authorization request to the browser", res.Error)
	}
	if res.RowsAffected == 0 { // another browser came first just now
		return s.sendToClient(e, &req.Parameters, url.Values{"error": {"access_denied"}, "error_description": {requestFromAnotherDevice}})
	}
	s.authorizationRequestExpires(expires)

	client, err := s.oauthProvider.ClientManager.GetClient(ctx, req.ClientId)
	if err != nil {
		logger.Warn("getting the client of an authorization request", "client_id", logText(req.ClientId), "error", err)
		return s.renderMessage(e, http.StatusBadRequest, "Can't identify the app", "The app at "+clientHost(req.ClientId)+" didn't describe itself as it should. Go back to it and start again.")
	}

	sess, err := session.Get(s.config.SessionCookieKey, e)
	if err != nil {
		return s.authorizeFailed(e, logger, "reading browser session", err)
	}

	appName := strings.TrimSpace(client.Metadata.ClientName)
	if appName == "" {
		appName = clientHost(client.Metadata.ClientID)
	}

	repo, _, accounts, err := s.getSessionRepoAndAccountsFromSessionOrErr(e, ctx, sess)
	if err != nil && !errors.Is(err, ErrSessionUnauthenticated) {
		return s.authorizeFailed(e, logger, "reading signed-in accounts", err)
	}
	accounts = accountsFor(sess, req, accounts)
	if repo != nil && !canContinueAs(sess, req, repo.Repo.Did) {
		repo = nil
	}
	prompt := ""
	if req.Parameters.Prompt != nil {
		prompt = *req.Parameters.Prompt
	}
	// Public clients get the sign-in page instead: on the reference their
	// select_account counts as "consent".
	if prompt == "select_account" && len(accounts) == 0 && req.ClientAuth.Method != "none" {
		return s.endAuthorization(e, logger, req, "account_selection_required", "Account selection required")
	}

	hasLoginHint := req.Parameters.LoginHint != nil && *req.Parameters.LoginHint != ""
	if hasLoginHint {
		// Only the account the client named will do.
		did, err := s.resolveLoginHintToDid(ctx, *req.Parameters.LoginHint)
		accounts = slices.DeleteFunc(accounts, func(a models.RepoActor) bool { return err != nil || a.Repo.Did != did })
		repo = nil
		if len(accounts) == 1 {
			repo = &accounts[0]
			setActiveSessionDid(sess, did)
			s.applyAccountSessionOptions(sess, int(AccountSessionMaxAge.Seconds()))
			if err := sess.Save(e.Request(), e.Response()); err != nil {
				return s.authorizeFailed(e, logger, "saving browser session", err)
			}
		}
	}

	// The client asks for an answer without any page. It never gets a code
	// this way, because consent isn't remembered.
	if prompt == "none" {
		if hasLoginHint && repo != nil && !repo.Repo.Deactivated {
			return s.endAuthorization(e, logger, req, "consent_required", "User consent required")
		}
		return s.endAuthorization(e, logger, req, "login_required", "Login is required")
	}

	asked := e.QueryParams().Has(promptedParam)
	if prompt == "login" {
		asked = repo != nil
	}
	if slices.Contains(accountPrompts, prompt) && !asked {
		username := ""
		if hasLoginHint {
			username = *req.Parameters.LoginHint
		}
		q := e.QueryParams()
		q.Set(promptedParam, "1")
		return e.Render(200, "signin.html", map[string]any{
			"QueryParams": q.Encode(),
			"Accounts":    accounts,
			"AppName":     appName,
			"AppHost":     clientHost(client.Metadata.ClientID),
			"Username":    username,
			"Hostname":    s.config.Hostname,
		})
	}
	if repo == nil {
		return e.Redirect(303, "/account/signin?"+queryParams)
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
		"flashes":      getFlashesFromSession(e, sess),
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
	// This is for no account in particular, so it doesn't matter which is
	// active, or whether one is.
	if req.AcceptOrRejct == "reject" {
		return s.denyAuthorization(e, logger, authReq, "The user rejected the request")
	}

	repo, sess, err := s.getSessionRepoOrErr(e)
	if err != nil && !errors.Is(err, ErrSessionUnauthenticated) {
		return s.authorizeFailed(e, logger, "reading signed-in account", err)
	}
	// Keep the OAuth request so that the user returns to it.
	q := url.Values{"client_id": {authReq.ClientId}, "request_uri": {req.RequestUri}}
	if authReq.Parameters.Prompt != nil && slices.Contains(accountPrompts, *authReq.Parameters.Prompt) {
		q.Set(promptedParam, "1")
	}
	// The form may be from before the user changed accounts, or made by hand,
	// so check again that this account will do.
	if err != nil || !canContinueAs(sess, authReq, repo.Repo.Did) {
		return e.Redirect(303, "/account/signin?"+q.Encode())
	}
	// The user agreed as the account that the page named. The reference's page
	// sends that account too.
	if !formIsFor(e, repo) {
		return s.outdatedForm(e, sess, repo, "/oauth/authorize?"+q.Encode())
	}

	if repo.Repo.Deactivated {
		return s.denyAuthorization(e, logger, authReq, "This account has been deactivated")
	}

	code := oauth.GenerateCode()

	// Only the first accept wins, even if the form is submitted twice.
	// Start the code's exchange window at consent, not at request creation.
	expires := time.Now().Add(constants.AuthorizationInactivityTimeout)
	res := s.db.Exec(ctx, "UPDATE oauth_authorization_requests SET sub = ?, session_version = ?, code = ?, accepted = ?, ip = ?, expires_at = ? WHERE request_id = ? AND sub IS NULL AND code IS NULL", nil, repo.Repo.Did, repo.SessionVersion, code, true, e.RealIP(), expires, authReq.RequestId)
	if res.Error != nil {
		return s.authorizeFailed(e, logger, "updating authorization request", res.Error)
	}
	if res.RowsAffected == 0 {
		return s.denyAuthorization(e, logger, authReq, requestAlreadyAuthorized)
	}
	s.authorizationRequestExpires(expires)

	return s.sendToClient(e, &authReq.Parameters, url.Values{"code": {code}})
}
