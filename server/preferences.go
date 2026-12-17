package server

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/lexcheck"
	"github.com/haileyok/cocoon/internal/rawjson"
)

const (
	preferencesNamespace = "app.bsky"
	personalDetailsPref  = "app.bsky.actor.defs#personalDetailsPref"
	declaredAgePref      = "app.bsky.actor.defs#declaredAgePref"
)

// putPreferencesInput is app.bsky.actor.putPreferences's input. A preference
// type that is not listed is accepted as it is.
var putPreferencesInput = func() lexcheck.Schema {
	const defs = "app.bsky.actor.defs#"
	types := map[string]lexcheck.Schema{}
	def := func(name string, fields ...lexcheck.Field) lexcheck.Schema {
		schema := lexcheck.Typed(name, fields...)
		types[name] = schema
		return schema
	}
	var (
		required, optional, withDefault = lexcheck.Required, lexcheck.Optional, lexcheck.Default
		boolean, str, array             = lexcheck.Schema(lexcheck.Boolean), lexcheck.Schema(lexcheck.String), lexcheck.Array
		rules                           = func(types map[string]lexcheck.Schema) lexcheck.Schema {
			return array(lexcheck.OpenUnion(types), 5)
		}
	)
	def(defs+"adultContentPref", withDefault("enabled", boolean, "false"))
	def(defs+"contentLabelPref",
		required("label", str), optional("labelerDid", lexcheck.DID), required("visibility", str))
	def(defs+"savedFeedsPref",
		required("saved", array(lexcheck.ATURI, 0)), required("pinned", array(lexcheck.ATURI, 0)),
		optional("timelineIndex", lexcheck.Integer))
	def(defs+"savedFeedsPrefV2", required("items", array(lexcheck.Typed(defs+"savedFeed",
		required("id", str), required("type", str), required("value", str), required("pinned", boolean)), 0)))
	def(personalDetailsPref, optional("birthDate", lexcheck.Datetime))
	def(declaredAgePref,
		optional("isOverAge13", boolean), optional("isOverAge16", boolean), optional("isOverAge18", boolean))
	def(defs+"feedViewPref",
		required("feed", str), optional("hideReplies", boolean), optional("hideReposts", boolean),
		optional("hideQuotePosts", boolean), optional("hideRepliesByLikeCount", lexcheck.Integer),
		withDefault("hideRepliesByUnfollowed", boolean, "true"))
	def(defs+"threadViewPref", optional("sort", str))
	def(defs+"interestsPref",
		required("tags", array(lexcheck.MaxString(640, 64), 100)), optional("updatedAt", lexcheck.Datetime))
	def(defs+"mutedWordsPref", required("items", array(lexcheck.Typed(defs+"mutedWord",
		optional("id", str), required("value", lexcheck.MaxString(10000, 1000)),
		required("targets", array(lexcheck.MaxString(640, 64), 0)), optional("expiresAt", lexcheck.Datetime),
		withDefault("actorTarget", str, `"all"`)), 0)))
	def(defs+"hiddenPostsPref", required("items", array(lexcheck.ATURI, 0)))
	def(defs+"bskyAppStatePref",
		optional("nuxs", array(lexcheck.Typed(defs+"nux",
			required("id", lexcheck.MaxString(100, 0)), optional("data", lexcheck.MaxString(3000, 300)),
			withDefault("completed", boolean, "false"), optional("expiresAt", lexcheck.Datetime)), 100)),
		optional("isBetaUser", boolean),
		optional("queuedNudges", array(lexcheck.MaxString(100, 0), 1000)),
		optional("activeProgressGuide", lexcheck.Typed(defs+"bskyAppProgressGuide",
			required("guide", lexcheck.MaxString(100, 0)))))
	def(defs+"labelersPref", required("labelers", array(lexcheck.Typed(defs+"labelerPrefItem",
		required("did", lexcheck.DID)), 0)))
	def(defs+"postInteractionSettingsPref",
		optional("threadgateAllowRules", rules(map[string]lexcheck.Schema{
			"app.bsky.feed.threadgate#listRule": lexcheck.Object(required("list", lexcheck.ATURI)),
		})),
		optional("postgateEmbeddingRules", rules(nil)))
	def(defs+"verificationPrefs", withDefault("hideBadges", boolean, "false"))
	def(defs+"liveEventPreferences",
		withDefault("hideAllFeeds", boolean, "false"), optional("hiddenFeedIds", array(str, 0)))
	return lexcheck.Object(required("preferences", array(lexcheck.OpenUnion(types), 0)))
}()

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
	body, err := rawjson.ParseObject(raw)
	if err != nil {
		return nil
	}
	items, err := rawjson.ParseArray(body.Get("preferences"))
	if err != nil {
		return nil
	}
	prefs := make([]preference, 0, len(items))
	for _, item := range items {
		p := preference{value: item}
		if obj, err := rawjson.ParseObject(item); err == nil {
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
	return rawjson.Object{{Name: "preferences", Value: rawjson.EncodeArray(items)}}.Encode()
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
