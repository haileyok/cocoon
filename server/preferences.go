package server

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/jsonscan"
)

const (
	preferencesNamespace = "app.bsky"
	personalDetailsPref  = "app.bsky.actor.defs#personalDetailsPref"
	declaredAgePref      = "app.bsky.actor.defs#declaredAgePref"
)

// preference is one entry of an account's preferences. Its type is empty if it
// has none, which only values stored before putPreferences checked its input can
// be.
type preference struct {
	typ   string
	value json.RawMessage
}

func (p preference) inNamespace() bool {
	return p.typ == preferencesNamespace || strings.HasPrefix(p.typ, preferencesNamespace+".")
}

// allowed reports whether the session may see and change the preference:
// personal details are only for a full session, not for an OAuth client.
func (p preference) allowed(fullAccess bool) bool {
	return fullAccess || p.typ != personalDetailsPref
}

// parsePreferences reads the list out of a putPreferences body or out of
// repos.preferences, which holds one. Until putPreferences checked its input
// that column took any JSON object, so whatever is not a list reads as none.
func parsePreferences(raw []byte) []preference {
	raw, err := jsonscan.Parse(raw)
	if err != nil {
		return nil
	}
	body, err := openObject(raw)
	if err != nil {
		return nil
	}
	items, err := openArray(body.Get("preferences"))
	if err != nil {
		return nil
	}
	prefs := make([]preference, 0, len(items))
	for _, item := range items {
		p := preference{value: item}
		if obj, err := openObject(item); err == nil {
			p.typ, _ = obj.String("$type")
		}
		prefs = append(prefs, p)
	}
	return prefs
}

func encodePreferences(prefs []preference) json.RawMessage {
	items := make([]json.RawMessage, len(prefs))
	for i := range prefs {
		items[i] = prefs[i].value
	}
	return jsonObject{{Name: "preferences", Value: encodeJSONArray(items)}}.Encode()
}

// replacePreferences puts an account's app.bsky preferences in place of the
// stored ones. Everything else that is stored stays.
func (s *Server) replacePreferences(ctx context.Context, did string, prefs []preference, fullAccess bool) error {
	return s.db.Transaction(ctx, func(tx *db.DB) error {
		query := "SELECT preferences FROM repos WHERE did = ?"
		if tx.Client().Dialector.Name() == "postgres" {
			query += " FOR UPDATE" // SQLite's transactions hold the write lock from the start
		}
		var raw []byte
		if err := tx.Raw(ctx, query, nil, did).Row().Scan(&raw); err != nil {
			return err
		}
		var next []preference
		for _, p := range parsePreferences(raw) {
			if !p.inNamespace() || !p.allowed(fullAccess) {
				next = append(next, p)
			}
		}
		for _, p := range prefs {
			if p.typ != declaredAgePref { // worked out from the birth date, not set
				next = append(next, p)
			}
		}
		return tx.Exec(ctx, "UPDATE repos SET preferences = ? WHERE did = ?", nil, []byte(encodePreferences(next)), did).Error
	})
}
