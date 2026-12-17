package server

import (
	"errors"
	"net/url"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/feedgen"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/xrpcclient"
	"github.com/jcalabro/atmos"
	"github.com/labstack/echo/v4"
)

func (s *Server) handleProxyBskyFeedGetFeed(e echo.Context) error {
	logger := s.logger.With("name", "handleProxyBskyFeedGetFeed")

	feedUri, err := atmos.ParseATURI(e.QueryParam("feed"))
	if err != nil {
		return helpers.InputError(e, to.StringPtr("invalid feed uri"))
	}

	target, err := s.proxyTargetFor(e.Request(), "app.bsky.feed.getFeed")
	if err != nil {
		return s.writeProxyError(e, err)
	}
	audience := target.audience()
	// Both operations are authorized against the selected AppView, before
	// looking up the generator whose DID is used in the outgoing service token.
	for _, method := range []string{"app.bsky.feed.getFeed", "app.bsky.feed.getFeedSkeleton"} {
		if !s.hasRPCScope(e, audience, method) {
			return helpers.InsufficientScopeError(e, "rpc:"+method+"?aud="+url.QueryEscape(audience))
		}
	}

	httpClient := s.proxyHTTPClient
	if httpClient == nil {
		httpClient = defaultProxyHTTPClient
	}
	ctx := s.proxyMetricsContext(e.Request().Context(), audience, target.endpoint)
	feedGeneratorDid, err := feedgen.Lookup(ctx, httpClient, target.endpoint,
		feedUri.Authority().String(), feedUri.Collection().String(), feedUri.RecordKey().String())
	var xrpcErr *xrpcclient.Error
	if errors.As(err, &xrpcErr) && xrpcErr.StatusCode >= 400 && xrpcErr.StatusCode < 500 {
		return helpers.InputError(e, to.StringPtr("could not find feed generator record"))
	}
	if errors.Is(err, feedgen.ErrNotFeedGenerator) {
		return helpers.InputError(e, to.StringPtr("feed uri does not point to a feed generator"))
	}
	if err != nil {
		logger.Error("could not get feed generator record", "feed", feedUri.String(), "error", err)
		return helpers.ServerError(e, nil)
	}

	if feedGeneratorDid == "" {
		feedGeneratorDid = target.did
	}
	return s.forward(e, target, feedGeneratorDid, "app.bsky.feed.getFeedSkeleton")
}
