package server

import (
	"time"

	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

func (s *Server) handleAgeAssurance(e echo.Context) error {
	repo := e.Get("repo").(*models.RepoActor)

	resp := map[string]any{
		"state": map[string]any{
			"status":          "assured",
			"access":          "full",
			"lastInitiatedAt": httpclient.FormatISO8601(time.Now()),
		},
		"metadata": map[string]any{
			"accountCreatedAt": httpclient.FormatISO8601(repo.CreatedAt),
		},
	}

	return e.JSON(200, resp)
}
