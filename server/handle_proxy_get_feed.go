package server

import (
	"errors"
	"net/url"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/bluesky-social/indigo/api/atproto"
	"github.com/bluesky-social/indigo/api/bsky"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/bluesky-social/indigo/xrpc"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/labstack/echo/v4"
)

func (s *Server) handleProxyBskyFeedGetFeed(e echo.Context) error {
	logger := s.logger.With("name", "handleProxyBskyFeedGetFeed")

	feedUri, err := syntax.ParseATURI(e.QueryParam("feed"))
	if err != nil {
		return helpers.InputError(e, to.StringPtr("invalid feed uri"))
	}

	appViewEndpoint, _, audience, err := s.getAtprotoProxyEndpointFromRequest(e)
	if err != nil {
		return s.proxyTargetError(e, logger, err)
	}
	// Both operations are authorized against the selected AppView, before
	// looking up the generator whose DID is used in the outgoing service token.
	for _, method := range []string{"app.bsky.feed.getFeed", "app.bsky.feed.getFeedSkeleton"} {
		if !s.hasRPCScope(e, audience, method) {
			return helpers.InsufficientScopeError(e, "rpc:"+method+"?aud="+url.QueryEscape(audience))
		}
	}

	appViewClient := xrpc.Client{
		Host:   appViewEndpoint,
		Client: s.proxyHTTPClient,
	}
	if appViewClient.Client == nil {
		appViewClient.Client = defaultProxyHTTPClient
	}
	ctx := s.proxyMetricsContext(e.Request().Context(), audience, appViewEndpoint)
	feedRecord, err := atproto.RepoGetRecord(ctx, &appViewClient, "", feedUri.Collection().String(), feedUri.Authority().String(), feedUri.RecordKey().String())
	if err != nil {
		var xrpcErr *xrpc.Error
		if errors.As(err, &xrpcErr) && xrpcErr.StatusCode >= 400 && xrpcErr.StatusCode < 500 {
			return helpers.InputError(e, to.StringPtr("could not find feed generator record"))
		}
		logger.Error("could not get feed generator record", "feed", feedUri.String(), "error", err)
		return helpers.ServerError(e, nil)
	}
	if feedRecord == nil || feedRecord.Value == nil {
		return helpers.ServerError(e, nil)
	}
	generator, ok := feedRecord.Value.Val.(*bsky.FeedGenerator)
	if !ok || generator == nil {
		return helpers.InputError(e, to.StringPtr("feed uri does not point to a feed generator"))
	}
	feedGeneratorDid := generator.Did

	e.Set("proxyTokenLxm", "app.bsky.feed.getFeedSkeleton")
	e.Set("proxyTokenAud", feedGeneratorDid)

	return s.handleProxy(e)
}
