package server

import "github.com/labstack/echo/v4"

func (s *Server) handleHealth(e echo.Context) error {
	body := map[string]any{
		"version": "cocoon " + s.config.Version,
	}
	if s.config.SpacesMigration.State != spacesMigrationComplete {
		progress, err := s.spacesMigrationProgress(e.Request().Context())
		if err != nil {
			s.logger.Error("error summarizing spaces migration", "error", err)
		} else {
			body["spacesMigration"] = progress
		}
	}
	return e.JSON(200, body)
}
