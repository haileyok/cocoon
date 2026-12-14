package server

import (
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

// handleDeleteSession revokes the session the presented credential belongs
// to: a legacy refresh token and every access token issued from it, a legacy
// access token and its refresh token, or an OAuth token row (which holds
// both its access and refresh token).
func (s *Server) handleDeleteSession(e echo.Context) error {
	ctx := e.Request().Context()

	token, _ := e.Get("token").(string)
	kind, _ := e.Get("credentialKind").(credentialKind)

	switch kind {
	case credentialLegacyRefresh:
		if err := s.db.Exec(ctx, "DELETE FROM refresh_tokens WHERE token = ?", nil, token).Error; err != nil {
			s.logger.Error("error deleting refresh token from db", "error", err)
			return helpers.ServerError(e, nil)
		}
		if err := s.db.Exec(ctx, "DELETE FROM tokens WHERE refresh_token = ?", nil, token).Error; err != nil {
			s.logger.Error("error deleting access tokens from db", "error", err)
			return helpers.ServerError(e, nil)
		}
	case credentialLegacyAccess:
		var acctok models.Token
		if err := s.db.Raw(ctx, "DELETE FROM tokens WHERE token = ? RETURNING *", nil, token).Scan(&acctok).Error; err != nil {
			s.logger.Error("error deleting access token from db", "error", err)
			return helpers.ServerError(e, nil)
		}
		if err := s.db.Exec(ctx, "DELETE FROM refresh_tokens WHERE token = ?", nil, acctok.RefreshToken).Error; err != nil {
			s.logger.Error("error deleting refresh token from db", "error", err)
			return helpers.ServerError(e, nil)
		}
	case credentialOAuth:
		if err := s.db.Exec(ctx, "DELETE FROM oauth_tokens WHERE token = ?", nil, token).Error; err != nil {
			s.logger.Error("error deleting oauth token from db", "error", err)
			return helpers.ServerError(e, nil)
		}
	default:
		// A service token is not a session.
		return e.JSON(400, map[string]string{"error": "InvalidToken", "message": "Not a session token"})
	}

	return e.NoContent(200)
}
