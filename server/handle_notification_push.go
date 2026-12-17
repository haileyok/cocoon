package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/lexcheck"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

// The inputs of registerPush and unregisterPush.
var (
	unregisterPushInput = lexcheck.Object(pushFields...)
	registerPushInput   = lexcheck.Object(append(pushFields, lexcheck.Optional("ageRestricted", lexcheck.Boolean))...)
	pushFields          = []lexcheck.Field{
		lexcheck.Required("appId", lexcheck.String),
		lexcheck.Required("token", lexcheck.String),
		lexcheck.Required("platform", lexcheck.String),
		lexcheck.Required("serviceDid", lexcheck.DID),
	}
)

// handlePushRegistration answers app.bsky.notification.registerPush and
// unregisterPush. They are older than the atproto-proxy header and name the
// service that sends the notifications in their body instead.
func (s *Server) handlePushRegistration(e echo.Context) error {
	if s.config.FallbackProxy == "" {
		return s.handleProxy(e) // as the reference does without an AppView
	}
	method, ok := xrpcMethod(e)
	if !ok {
		return writeInvalidRequest(e, "invalid xrpc method")
	}
	schema := registerPushInput
	if strings.HasSuffix(method, ".unregisterPush") {
		schema = unregisterPushInput
	}
	body, err := readCheckedJSON(e.Request(), schema)
	if err != nil {
		return writeBodyError(e, err)
	}
	var input struct {
		ServiceDID string `json:"serviceDid"`
	}
	if err := json.Unmarshal(body, &input); err != nil {
		return writeInvalidRequest(e, "invalid serviceDid")
	}
	aud := input.ServiceDID + "#bsky_notif"
	if !s.hasRPCScope(e, aud, method) {
		return helpers.InsufficientScopeError(e, "rpc:"+method+"?aud="+url.QueryEscape(aud))
	}
	target, err := s.notificationTarget(e, input.ServiceDID)
	if err != nil {
		return s.writeProxyError(e, err)
	}

	ctx := s.proxyMetricsContext(e.Request().Context(), target.audience(), target.endpoint)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(target.endpoint, "/")+"/xrpc/"+method, bytes.NewReader(body))
	if err != nil {
		return s.writeProxyError(e, unreachable(err))
	}
	token, err := mintServiceToken(e.Get("repo").(*models.RepoActor), target.did, method)
	if err != nil {
		return s.writeProxyError(e, err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "")
	resp, err := s.doUpstream(req)
	if err != nil {
		return s.writeProxyError(e, err)
	}
	_ = resp.Body.Close() // neither method has an output
	return e.NoContent(http.StatusOK)
}

// notificationTarget finds where to reach did's notification service. Our own
// AppView has one, whether its DID document says so or not.
func (s *Server) notificationTarget(e echo.Context, did string) (proxyTarget, error) {
	ctx := e.Request().Context()
	if appView, _, _ := strings.Cut(s.config.FallbackProxy, "#"); did == appView {
		return s.resolveProxyTarget(ctx, s.config.FallbackProxy)
	}
	doc, err := s.passport.FetchDoc(ctx, did)
	var mismatch *identity.DidDocIdMismatchError
	switch {
	case hasNoDIDDoc(did, err):
		return proxyTarget{}, badProxyTarget("could not resolve did document: " + did).because(err)
	case errors.As(err, &mismatch):
		return proxyTarget{}, badProxyTarget("invalid did document: " + did).because(err)
	case err != nil:
		return proxyTarget{}, fmt.Errorf("resolve notification service: %w", err)
	}
	endpoint, ok := didDocService(doc, "bsky_notif")
	if !ok || !hasServiceType(doc, "bsky_notif", "BskyNotificationService") {
		return proxyTarget{}, badProxyTarget("invalid notification service details in did document: " + did)
	}
	return proxyTarget{did: did, serviceID: "bsky_notif", endpoint: endpoint}, nil
}

// hasServiceType reports whether the service didDocService finds under id has
// the type typ.
func hasServiceType(doc *identity.DidDoc, id, typ string) bool {
	for _, svc := range doc.Service {
		if svc.Id == "#"+id || svc.Id == doc.Id+"#"+id {
			return svc.Type == typ
		}
	}
	return false
}
