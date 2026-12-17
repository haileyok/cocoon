package server

import (
	"net/http"
	"strings"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

// This is kinda lame. Not great to implement app.bsky in the pds, but alas

func (s *Server) handleActorPutPreferences(e echo.Context) error {
	repo := e.Get("repo").(*models.RepoActor)

	body, err := xrpc.ReadBody(e, "app.bsky.actor.putPreferences", xrpc.Limit(300<<10))
	if err != nil {
		return xrpc.Write(e, err)
	}
	prefs := parsePreferences(body.JSON())
	fullAccess := hasFullAccess(e)
	var denied []string
	for _, p := range prefs {
		if !p.inNamespace() {
			return xrpc.InvalidRequest(e, "Some preferences are not in the "+preferencesNamespace+" namespace")
		}
		if !p.allowed(fullAccess) {
			denied = append(denied, p.typ)
		}
	}
	if len(denied) > 0 {
		return xrpc.InvalidRequest(e, "Do not have authorization to set preferences: "+strings.Join(denied, ", "))
	}

	if err := s.replacePreferences(e.Request().Context(), repo.Repo.Did, prefs, fullAccess); err != nil {
		return err
	}
	return e.NoContent(http.StatusOK)
}

// hasFullAccess reports whether the session is the account's own, rather than
// an OAuth client's.
func hasFullAccess(e echo.Context) bool {
	return e.Get("credentialKind") == credentialLegacyAccess
}
