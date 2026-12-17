package server

import (
	"net/http"
	"strings"

	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

// This is kinda lame. Not great to implement app.bsky in the pds, but alas

func (s *Server) handleActorPutPreferences(e echo.Context) error {
	repo := e.Get("repo").(*models.RepoActor)

	body, err := readCheckedJSON(e.Request(), putPreferencesInput)
	if err != nil {
		return writeBodyError(e, err)
	}
	prefs := parsePreferences(body)
	fullAccess := hasFullAccess(e)
	var denied []string
	for _, p := range prefs {
		if !p.inNamespace() {
			return writeInvalidRequest(e, "Some preferences are not in the "+preferencesNamespace+" namespace")
		}
		if !p.allowed(fullAccess) {
			denied = append(denied, p.typ)
		}
	}
	if len(denied) > 0 {
		return writeInvalidRequest(e, "Do not have authorization to set preferences: "+strings.Join(denied, ", "))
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
