package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/haileyok/cocoon/internal/feedgen"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/rawjson"
	"github.com/jcalabro/atmos"
	"github.com/labstack/echo/v4"
)

// maxUpstreamResponseBytes bounds a response that has to be read whole, as
// opposed to one that is passed on.
const maxUpstreamResponseBytes = 10 << 20

func (s *Server) handleProxyBskyFeedGetFeed(e echo.Context) error {
	const method, skeleton = "app.bsky.feed.getFeed", "app.bsky.feed.getFeedSkeleton"
	if s.config.FallbackProxy == "" {
		return s.handleProxy(e) // there is no AppView to ask for the generator
	}

	feed := e.QueryParam("feed")
	if feed == "" {
		return writeInvalidRequest(e, "Invalid "+method+` params: Missing required key "feed"`)
	}
	feedURI, err := atmos.ParseATURI(feed)
	if err != nil {
		return writeInvalidRequest(e, "Invalid "+method+" params: Invalid at-uri (got "+string(rawjson.Quote(feed))+")")
	}

	target, err := s.proxyTargetFor(e.Request(), method)
	if err != nil {
		return s.writeProxyError(e, err)
	}
	// Both operations are authorized against the selected AppView, before
	// looking up the generator whose DID is used in the outgoing service token.
	for _, lxm := range []string{method, skeleton} {
		if !s.hasRPCScope(e, target.audience(), lxm) {
			return helpers.InsufficientScopeError(e, "rpc:"+lxm+"?aud="+url.QueryEscape(target.audience()))
		}
	}

	generator, err := s.feedGeneratorDID(e, feedURI)
	if err != nil {
		return s.writeProxyError(e, err)
	}
	// The token is for the feed generator. The AppView passes it on when it
	// asks for the feed's skeleton.
	return s.forward(e, target, generator, skeleton)
}

// feedGeneratorDID reads the DID of a feed's generator from the feed's record,
// as the configured AppView has it. The AppView a client names has no say in
// whom the token is for.
func (s *Server) feedGeneratorDID(e echo.Context, feed atmos.ATURI) (string, error) {
	// The reference's name for this error, though the lexicon says UnknownFeed.
	unresolved := &proxyError{status: http.StatusBadRequest, name: "InvalidRequestError", message: "could not resolve feed did"}
	if feed.Authority() == "" || feed.Collection() == "" || feed.RecordKey() == "" {
		return "", unresolved
	}
	body, err := s.queryAppView(e, "com.atproto.repo.getRecord", url.Values{
		"repo":       {feed.Authority().String()},
		"collection": {feed.Collection().String()},
		"rkey":       {feed.RecordKey().String()},
	}, "")
	if err != nil {
		return "", err
	}
	var record struct {
		Value json.RawMessage `json:"value"`
	}
	if err := json.Unmarshal(body, &record); err != nil {
		return "", badUpstreamResponse(err)
	}
	did, err := feedgen.DID(record.Value)
	if err != nil || did == "" {
		return "", unresolved.because(err)
	}
	return did, nil
}

// queryAppView asks the configured AppView something on the server's own
// account, or on a user's with a service token for the method. Its error is a
// *proxyError unless the AppView could not be resolved.
func (s *Server) queryAppView(e echo.Context, method string, params url.Values, token string) (json.RawMessage, error) {
	ctx := e.Request().Context()
	target, err := s.resolveProxyTarget(ctx, s.config.FallbackProxy)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(s.proxyMetricsContext(ctx, target.audience(), target.endpoint),
		http.MethodGet, strings.TrimSuffix(target.endpoint, "/")+"/xrpc/"+method+"?"+params.Encode(), nil)
	if err != nil {
		return nil, unreachable(err)
	}
	req.Header.Set("User-Agent", "")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := s.doUpstream(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamResponseBytes+1))
	if err != nil {
		return nil, unreachable(err)
	}
	if len(body) > maxUpstreamResponseBytes {
		return nil, badUpstreamResponse(errors.New("upstream response too large"))
	}
	return body, nil
}

// badUpstreamResponse is a successful response that makes no sense.
func badUpstreamResponse(cause error) *proxyError {
	return &proxyError{status: http.StatusBadGateway, name: "InvalidResponse", message: "Unable to parse response payload", cause: cause}
}
