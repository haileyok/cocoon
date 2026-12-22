package server

import "github.com/labstack/echo/v4"

func (s *Server) handleRobots(e echo.Context) error {
	return plainText(e, "# Beep boop beep boop\n\n# Crawl me 🥺\nUser-agent: *\nAllow: /")
}
