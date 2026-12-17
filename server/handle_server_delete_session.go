package server

import (
	"fmt"

	"github.com/haileyok/cocoon/internal/xrpc"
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
			return xrpc.InternalError(e, fmt.Errorf("ending session: %w", err))
		}
	case credentialOAuth:
		token, _ := e.Get("token").(string)
		if err := s.db.Exec(ctx, "DELETE FROM oauth_tokens WHERE token = ?", nil, token).Error; err != nil {
			return xrpc.InternalError(e, fmt.Errorf("deleting OAuth token: %w", err))
		}
	default:
		// A service token is not a session.
		return xrpc.InvalidToken(e, "Not a session token")
	}

	return e.NoContent(200)
}
