package server

import (
	"strings"
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

type ComAtprotoSyncListReposResponse struct {
	Cursor *string                           `json:"cursor,omitempty"`
	Repos  []ComAtprotoSyncListReposRepoItem `json:"repos"`
}

type ComAtprotoSyncListReposRepoItem struct {
	Did    string  `json:"did"`
	Head   string  `json:"head"`
	Rev    string  `json:"rev"`
	Active bool    `json:"active"`
	Status *string `json:"status,omitempty"`
}

// listReposRow is the part of a repos row listRepos reads. Selecting only
// these columns keeps signing keys and password hashes out of the scan.
type listReposRow struct {
	Did string
	// CreatedKey is created_at as the keyset compares it: on SQLite the
	// stored text itself, on Postgres the timestamp formatted with full
	// precision.
	CreatedKey  string
	CreatedAt   *time.Time
	Rev         string
	Root        []byte
	Deactivated bool
	TakedownRef *string
}

// listReposCursorSep separates the two halves of a listRepos cursor, as in
// the reference PDS's keyset cursors.
const listReposCursorSep = "::"

// A listRepos cursor is "<created_at key>::<did>". The reference PDS uses
// milliseconds for the first half, which is lossless there because it
// stores milliseconds; here it must be exact, or more than a page of rows
// sharing a millisecond would repeat forever.
//
// On SQLite created_at is whatever was stored: gorm/mattn's text
// "2006-01-02 15:04:05.999999999-07:00" in the server's zone at the time,
// an older ISO "…T…Z" string, or even a number. The key is that value as
// text (CAST(created_at AS TEXT)) and is bound back as text, so the query
// compares it exactly as SQLite compares the column (datetime has NUMERIC
// affinity: numbers as numbers, below all text, text as text). Re-formatting
// it as a time compared wrongly against rows stored in another format, and
// the same row and cursor came back every time. On Postgres created_at is
// a timestamptz, so the key is a full-precision timestamp.
type listReposCursor struct {
	key string
	at  time.Time // the key parsed, on Postgres
	did string
}

func (s *Server) listReposSQLite() bool {
	return s.db.Client().Dialector.Name() == "sqlite"
}

// listReposKeyChar reports whether b can appear in a stored created_at
// value: digits, letters (ISO "T"/"Z"), and the separators of the formats
// above. A key must start with a digit or a sign.
func listReposKeyChar(b byte) bool {
	return b >= '0' && b <= '9' || b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' ||
		b == ' ' || b == '-' || b == '+' || b == ':' || b == '.'
}

func (s *Server) unpackListReposCursor(cursor string) (listReposCursor, bool) {
	key, did, ok := strings.Cut(cursor, listReposCursorSep)
	if !ok || key == "" || len(key) > 64 || !strings.HasPrefix(did, "did:") {
		return listReposCursor{}, false
	}
	c := listReposCursor{key: key, did: did}
	if s.listReposSQLite() {
		if !(key[0] >= '0' && key[0] <= '9' || key[0] == '-' || key[0] == '+') {
			return listReposCursor{}, false
		}
		for i := 0; i < len(key); i++ {
			if !listReposKeyChar(key[i]) {
				return listReposCursor{}, false
			}
		}
	} else {
		t, err := time.Parse(time.RFC3339Nano, key)
		if err != nil {
			return listReposCursor{}, false
		}
		c.at = t
	}
	return c, true
}

// listReposQuery builds the page query: rows after the cursor (if any) in
// (created_at, did) order. Rows whose created_at is NULL are left out: a
// NULL compares as unknown, so no cursor can follow one, and its empty key
// would end the walk with a malformed cursor. Cocoon never writes a NULL
// created_at; leaving such a row out keeps the rest of the walk going.
func (s *Server) listReposQuery(after *listReposCursor, limit int) (string, []any) {
	createdKey := "CAST(created_at AS TEXT) AS created_key"
	if !s.listReposSQLite() {
		createdKey = "created_at"
	}
	query := "SELECT did, " + createdKey + ", rev, root, deactivated, takedown_ref FROM repos WHERE created_at IS NOT NULL"
	params := []any{}
	if after != nil {
		query += " AND (created_at, did) > (?, ?)"
		if s.listReposSQLite() {
			params = append(params, after.key, after.did)
		} else {
			params = append(params, after.at, after.did)
		}
	}
	query += " ORDER BY created_at ASC, did ASC LIMIT ?"
	return query, append(params, limit)
}

// listReposNextCursor is the cursor after row last. ok is false if it is the
// cursor the page was asked for: handing it back would make a crawler loop
// on it forever. The query only returns rows strictly after the cursor, so
// this takes a cursor whose key the database reads differently from how it
// was written; the check is on that symptom rather than on an ordering of
// its own, which would have to reproduce SQLite's affinity rules exactly.
func (s *Server) listReposNextCursor(incoming string, last listReposRow) (string, bool) {
	key := last.CreatedKey
	if !s.listReposSQLite() && last.CreatedAt != nil {
		key = last.CreatedAt.Format(time.RFC3339Nano)
	}
	next := key + listReposCursorSep + last.Did
	return next, next != incoming
}

// handleListRepos pages through every hosted repo, keyed on (created_at,
// did) like the reference PDS's listRepos. Following the cursor visits every
// account that exists for the whole walk exactly once. created_at comes from
// the local clock (and on SQLite orders as stored), so an account created
// during the walk is seen if it sorts after the cursor, which is usual but
// not guaranteed.
func (s *Server) handleListRepos(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleListRepos")

	// The lexicon allows a limit from 1 to 1000, default 500.
	limit, err := getLimitFromContext(e, 500)
	if err != nil || limit < 1 || limit > 1000 {
		return helpers.InputError(e, nil)
	}

	malformed := func() error {
		return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "Malformed cursor"})
	}
	raw := e.QueryParam("cursor")
	var after *listReposCursor
	if raw != "" {
		c, ok := s.unpackListReposCursor(raw)
		if !ok {
			return malformed()
		}
		after = &c
	}
	query, params := s.listReposQuery(after, limit)

	var rows []listReposRow
	if err := s.db.Raw(ctx, query, nil, params...).Scan(&rows).Error; err != nil {
		logger.Error("error listing repos", "error", err)
		return helpers.ServerError(e, nil)
	}

	items := make([]ComAtprotoSyncListReposRepoItem, 0, len(rows))
	for _, r := range rows {
		// An account whose repo has no commit yet (or an unreadable one) has
		// no head to report. The reference PDS leaves such accounts out (its
		// query inner-joins repo_root); one bad row must not fail the page.
		c, err := repoRootCID(r.Root)
		if err != nil {
			continue
		}
		status := (&models.Repo{Deactivated: r.Deactivated, TakedownRef: r.TakedownRef}).Status()
		items = append(items, ComAtprotoSyncListReposRepoItem{
			Did:    r.Did,
			Head:   c.String(),
			Rev:    r.Rev,
			Active: status == nil,
			Status: status,
		})
	}

	// As in the reference, any non-empty page carries a cursor; the page
	// after the last one is empty and has none. The cursor follows the last
	// row read, skipped or not, so a page of skipped rows still advances.
	var cursor *string
	if len(rows) > 0 {
		next, ok := s.listReposNextCursor(raw, rows[len(rows)-1])
		if !ok {
			logger.Warn("listRepos cursor does not advance", "cursor", raw)
			return malformed()
		}
		cursor = to.StringPtr(next)
	}

	return e.JSON(200, ComAtprotoSyncListReposResponse{
		Cursor: cursor,
		Repos:  items,
	})
}
