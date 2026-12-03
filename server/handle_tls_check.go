package server

import (
	"errors"
	"strings"

	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// handleTLSCheck is the ask endpoint for Caddy's on-demand TLS. Caddy only
// issues a certificate when it returns 200.
func (s *Server) handleTLSCheck(e echo.Context) error {
	domain := strings.ToLower(strings.TrimSpace(e.QueryParam("domain")))
	if domain == "" {
		return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "bad or missing domain query param"})
	}
	if domain == s.config.Hostname {
		return e.JSON(200, map[string]bool{"success": true})
	}
	if !s.isServiceHandle(domain) {
		return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "handles are not provided on this domain"})
	}
	if _, err := s.getActorByHandle(e.Request().Context(), domain); err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return e.JSON(404, map[string]string{"error": "NotFound", "message": "handle not found for this domain"})
		}
		s.logger.Error("error looking up handle for tls check", "error", err)
		return e.JSON(500, map[string]string{"error": "InternalServerError", "message": "Internal Server Error"})
	}
	return e.JSON(200, map[string]bool{"success": true})
}
