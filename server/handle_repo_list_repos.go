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
// On SQLite created_at is whatever text was stored: gorm/mattn's
// "2006-01-02 15:04:05.999999999-07:00" in the server's zone at the time,
// or an older ISO "…T…Z" string. SQLite compares and orders it as text, so
// the key is that text (CAST(created_at AS TEXT)) and is bound back as
// text: a re-formatted time compares wrongly against a row stored in a
// different format, and the same row and cursor come back every time. On
// Postgres created_at is a timestamptz, so the key is a timestamp.
type listReposCursor struct {
	key string
	at  time.Time // the key parsed, on Postgres
	did string
}

func (s *Server) listReposSQLite() bool {
	return s.db.Client().Dialector.Name() == "sqlite"
}

func (s *Server) unpackListReposCursor(cursor string) (listReposCursor, bool) {
	key, did, ok := strings.Cut(cursor, listReposCursorSep)
	if !ok || key == "" || !strings.HasPrefix(did, "did:") {
		return listReposCursor{}, false
	}
	c := listReposCursor{key: key, did: did}
	if !s.listReposSQLite() {
		t, err := time.Parse(time.RFC3339Nano, key)
		if err != nil {
			return listReposCursor{}, false
		}
		c.at = t
	}
	return c, true
}

// after reports whether row r sorts after cursor c, in the order the query
// uses: text then did on SQLite (BINARY collation is byte order, as Go's
// string comparison is), timestamp then did on Postgres.
func (s *Server) listReposAfter(r listReposRow, c listReposCursor) bool {
	if s.listReposSQLite() {
		return r.CreatedKey > c.key || (r.CreatedKey == c.key && r.Did > c.did)
	}
	if r.CreatedAt == nil {
		return false
	}
	return r.CreatedAt.After(c.at) || (r.CreatedAt.Equal(c.at) && r.Did > c.did)
}

// handleListRepos pages through every hosted repo, keyed on (created_at,
// did) like the reference PDS's listRepos. Following the cursor visits every
// account that exists for the whole walk exactly once. created_at comes from
// the local clock (and on SQLite orders as stored text), so an account
// created during the walk is seen if it sorts after the cursor, which is
// usual but not guaranteed.
func (s *Server) handleListRepos(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleListRepos")

	// The lexicon allows a limit from 1 to 1000, default 500.
	limit, err := getLimitFromContext(e, 500)
	if err != nil || limit < 1 || limit > 1000 {
		return helpers.InputError(e, nil)
	}

	createdKey := "CAST(created_at AS TEXT) AS created_key"
	if !s.listReposSQLite() {
		createdKey = "created_at"
	}
	query := "SELECT did, " + createdKey + ", rev, root, deactivated, takedown_ref FROM repos"
	params := []any{}
	var after *listReposCursor
	if raw := e.QueryParam("cursor"); raw != "" {
		c, ok := s.unpackListReposCursor(raw)
		if !ok {
			return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "Malformed cursor"})
		}
		after = &c
		query += " WHERE (created_at, did) > (?, ?)"
		if s.listReposSQLite() {
			params = append(params, c.key, c.did)
		} else {
			params = append(params, c.at, c.did)
		}
	}
	query += " ORDER BY created_at ASC, did ASC LIMIT ?"
	params = append(params, limit)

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
		last := rows[len(rows)-1]
		// A page that doesn't move past its cursor would hand the same
		// cursor back and a crawler would loop on it forever; fail instead.
		if after != nil && !s.listReposAfter(last, *after) {
			logger.Error("listRepos page did not advance past its cursor", "cursor", after.key, "did", after.did, "last", last.CreatedKey, "lastDid", last.Did)
			return helpers.ServerError(e, nil)
		}
		key := last.CreatedKey
		if !s.listReposSQLite() {
			if last.CreatedAt == nil {
				logger.Error("listRepos row without created_at", "did", last.Did)
				return helpers.ServerError(e, nil)
			}
			key = last.CreatedAt.Format(time.RFC3339Nano)
		}
		cursor = to.StringPtr(key + listReposCursorSep + last.Did)
	}

	return e.JSON(200, ComAtprotoSyncListReposResponse{
		Cursor: cursor,
		Repos:  items,
	})
}
