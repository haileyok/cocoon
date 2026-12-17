package server

import (
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/labstack/echo/v4"
)

// handleDeleteSession ends the session the presented credential belongs to, with
// every token issued for it. The reference PDS takes only a refresh token here
// and leaves access tokens to expire; an access token or an OAuth token is
// taken as well.
func (s *Server) handleDeleteSession(e echo.Context) error {
	ctx := e.Request().Context()

	kind, _ := e.Get("credentialKind").(credentialKind)
	switch kind {
	case credentialLegacyRefresh, credentialLegacyAccess:
		if err := s.endSession(ctx, requestSession(e)); err != nil {
			s.logger.Error("error ending session", "error", err)
			return helpers.ServerError(e, nil)
		}
	case credentialOAuth:
		token, _ := e.Get("token").(string)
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
