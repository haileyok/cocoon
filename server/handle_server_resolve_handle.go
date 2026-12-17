package server

import (
	"context"
	"errors"
	"strings"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

func (s *Server) handleResolveHandle(e echo.Context) error {
	logger := s.logger.With("name", "handleServerResolveHandle")

	type Resp struct {
		Did string `json:"did"`
	}

	handle := e.QueryParam("handle")

	if handle == "" {
		return helpers.InputError(e, to.StringPtr("Handle must be supplied in request."))
	}

	parsed, err := syntax.ParseHandle(handle)
	if err != nil {
		return helpers.InputError(e, to.StringPtr("Invalid handle."))
	}
	normalized := parsed.Normalize().String()

	if actor, err := s.getActorByHandle(e.Request().Context(), normalized); err == nil {
		return e.JSON(200, Resp{Did: actor.Did})
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		logger.Error("error looking up handle", "error", err)
		return helpers.ServerError(e, nil)
	}
	if s.isServiceSubdomain(normalized) || normalized == strings.ToLower(s.config.Hostname) {
		return helpers.InputError(e, to.StringPtr("HandleNotFound"))
	}

	ctx := context.WithValue(e.Request().Context(), "skip-cache", true)
	did, err := s.passport.ResolveHandle(ctx, normalized)
	if err != nil {
		if errors.Is(err, identity.ErrHandleNotFound) {
			logger.Debug("handle does not resolve", "handle", normalized, "error", err)
			return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "Unable to resolve handle"})
		}
		logger.Error("error resolving handle", "handle", normalized, "error", err)
		return helpers.ServerError(e, nil)
	}

	return e.JSON(200, Resp{
		Did: did,
	})
}
