package server

import (
	"context"
	"errors"
	"strings"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/jcalabro/atmos"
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

	parsed, err := atmos.ParseHandle(handle)
	if err != nil {
		return helpers.InputError(e, to.StringPtr("Invalid handle."))
	}
	normalized := parsed.Normalize().String()

	if actor, err := s.getAvailableActorByHandle(e.Request().Context(), normalized); err == nil {
		return e.JSON(200, Resp{Did: actor.Did})
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		logger.Error("error looking up handle", "error", err)
		return helpers.ServerError(e, nil)
	}
	if s.isServiceSubdomain(normalized) || normalized == strings.ToLower(s.config.Hostname) {
		// The reference's InvalidRequestError('Unable to resolve handle', 'HandleNotFound').
		return e.JSON(400, map[string]string{"error": "HandleNotFound", "message": "Unable to resolve handle"})
	}

	ctx := context.WithValue(e.Request().Context(), "skip-cache", true)
	did, err := s.passport.ResolveHandle(ctx, normalized)
	if err != nil {
		logger.Warn("unable to resolve handle", "handle", normalized, "error", err)
		return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "Unable to resolve handle"})
	}

	return e.JSON(200, Resp{
		Did: did,
	})
}
