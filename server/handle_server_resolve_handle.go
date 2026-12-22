package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/jcalabro/atmos"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

func (s *Server) handleResolveHandle(e echo.Context) error {
	logger := s.logger.With("name", "handleServerResolveHandle")

	type Resp struct {
		Did string `json:"did"`
	}

	params, err := xrpc.GetParams(e, "com.atproto.identity.resolveHandle")
	if err != nil {
		return xrpc.Write(e, err)
	}
	normalized := atmos.Handle(params.String("handle")).Normalize().String()

	if actor, err := s.getAvailableActorByHandle(e.Request().Context(), normalized); err == nil {
		return e.JSON(200, Resp{Did: actor.Did})
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return xrpc.InternalError(e, fmt.Errorf("looking up handle: %w", err))
	}
	if s.isServiceSubdomain(normalized) || normalized == strings.ToLower(s.config.Hostname) {
		return xrpc.Fail(e, 400, "HandleNotFound", "Unable to resolve handle")
	}

	ctx := context.WithValue(e.Request().Context(), "skip-cache", true)
	did, err := s.passport.ResolveHandle(ctx, normalized)
	if err != nil {
		if errors.Is(err, identity.ErrHandleNotFound) {
			logger.Debug("handle does not resolve", "handle", normalized, "error", err)
			return xrpc.InvalidRequest(e, "Unable to resolve handle")
		}
		return xrpc.InternalError(e, fmt.Errorf("resolving handle %s: %w", normalized, err))
	}

	return e.JSON(200, Resp{
		Did: did,
	})
}
