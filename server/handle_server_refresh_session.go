package server

import (
	"errors"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

type ComAtprotoServerRefreshSessionResponse struct {
	AccessJwt       string  `json:"accessJwt"`
	RefreshJwt      string  `json:"refreshJwt"`
	Handle          string  `json:"handle"`
	Did             string  `json:"did"`
	Email           string  `json:"email"`
	EmailConfirmed  bool    `json:"emailConfirmed"`
	EmailAuthFactor bool    `json:"emailAuthFactor"`
	Active          bool    `json:"active"`
	Status          *string `json:"status,omitempty"`
}

func (s *Server) handleRefreshSession(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleServerRefreshSession")

	if e.Get("credentialKind") != credentialLegacyRefresh {
		return helpers.InvalidTokenError(e)
	}
	repo := e.Get("repo").(*models.RepoActor)
	if repo.Repo.TakenDown() {
		return accountTakedownError(e)
	}

	sess, err := s.refreshSession(ctx, requestSession(e))
	if errors.Is(err, errSessionEnded) {
		return s.refuseEndedSession(e, requestSession(e))
	}
	if err != nil {
		logger.Error("error refreshing session", "error", err)
		return helpers.ServerError(e, nil)
	}

	hasSecondFactor, err := s.hasSecondFactor(ctx, &repo.Repo)
	if err != nil {
		logger.Error("checking second factor", "error", err)
		return helpers.ServerError(e, nil)
	}

	return e.JSON(200, ComAtprotoServerRefreshSessionResponse{
		AccessJwt:       sess.AccessToken,
		RefreshJwt:      sess.RefreshToken,
		Handle:          repo.Handle,
		Did:             repo.Repo.Did,
		Email:           repo.Email,
		EmailConfirmed:  repo.EmailConfirmedAt != nil,
		EmailAuthFactor: hasSecondFactor,
		Active:          repo.Active(),
		Status:          repo.Status(),
	})
}
