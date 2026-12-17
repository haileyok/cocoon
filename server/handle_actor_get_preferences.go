package server

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/haileyok/cocoon/internal/rawjson"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

// This is kinda lame. Not great to implement app.bsky in the pds, but alas

func (s *Server) handleActorGetPreferences(e echo.Context) error {
	// The preferences kept here are the configured AppView's. A client that
	// uses another AppView gets that one's.
	if svc := e.Request().Header.Get("atproto-proxy"); svc != "" && svc != s.config.FallbackProxy {
		return s.handleProxy(e)
	}
	repo := e.Get("repo").(*models.RepoActor)

	prefs := visiblePreferences(parsePreferences(repo.Preferences), hasFullAccess(e), time.Now())
	return e.Blob(http.StatusOK, echo.MIMEApplicationJSON, encodePreferences(prefs))
}

// visiblePreferences is what getPreferences answers with, out of everything
// stored: the app.bsky preferences the session may see, and the age bracket,
// which comes from the birth date even when the birth date itself is withheld.
func visiblePreferences(stored []preference, fullAccess bool, now time.Time) []preference {
	visible := make([]preference, 0, len(stored)+1)
	var birthDate string
	for _, p := range stored {
		if !p.inNamespace() || p.typ == declaredAgePref {
			continue
		}
		if p.typ == personalDetailsPref && birthDate == "" {
			obj, _ := rawjson.ParseObject(p.value)
			birthDate, _ = obj.String("birthDate")
		}
		if p.allowed(fullAccess) {
			visible = append(visible, p)
		}
	}
	if birthDate != "" {
		age, ok := ageAt(birthDate, now)
		value, _ := json.Marshal(struct {
			Over13 bool   `json:"isOverAge13"`
			Over16 bool   `json:"isOverAge16"`
			Over18 bool   `json:"isOverAge18"`
			Type   string `json:"$type"`
		}{ok && age >= 13, ok && age >= 16, ok && age >= 18, declaredAgePref})
		visible = append(visible, preference{typ: declaredAgePref, value: value})
	}
	return visible
}

// ageAt is how many birthdays have passed since birthDate, in UTC.
func ageAt(birthDate string, now time.Time) (int, bool) {
	born, err := time.Parse(time.RFC3339, birthDate)
	if err != nil {
		if born, err = time.Parse(time.DateOnly, birthDate); err != nil {
			return 0, false
		}
	}
	born, now = born.UTC(), now.UTC()
	age := now.Year() - born.Year()
	if now.Month() < born.Month() || (now.Month() == born.Month() && now.Day() < born.Day()) {
		age--
	}
	return age, true
}
