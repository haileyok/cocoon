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
	Did         string
	CreatedAt   time.Time
	Rev         string
	Root        []byte
	Deactivated bool
	TakedownRef *string
}

// listReposCursorSep separates the two halves of a listRepos cursor, as in
// the reference PDS's keyset cursors.
const listReposCursorSep = "::"

// packListReposCursor encodes the keyset position after a row. The time
// keeps its full precision and its UTC offset: SQLite stores created_at as
// text, so the bound parameter must format exactly as the stored value does
// for the comparison to be exact. (The reference PDS truncates to
// milliseconds, which is lossless there because it stores milliseconds.)
func packListReposCursor(createdAt time.Time, did string) string {
	return createdAt.Format(time.RFC3339Nano) + listReposCursorSep + did
}

func unpackListReposCursor(cursor string) (time.Time, string, bool) {
	ts, did, ok := strings.Cut(cursor, listReposCursorSep)
	if !ok || !strings.HasPrefix(did, "did:") {
		return time.Time{}, "", false
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return time.Time{}, "", false
	}
	return t, did, true
}

// handleListRepos pages through every hosted repo oldest first, keyed on
// (created_at, did) like the reference PDS's listRepos, so a crawler that
// follows the cursor sees every account, including ones created meanwhile.
func (s *Server) handleListRepos(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleListRepos")

	// The lexicon allows a limit from 1 to 1000, default 500.
	limit, err := getLimitFromContext(e, 500)
	if err != nil || limit < 1 || limit > 1000 {
		return helpers.InputError(e, nil)
	}

	query := "SELECT did, created_at, rev, root, deactivated, takedown_ref FROM repos"
	params := []any{}
	if cursor := e.QueryParam("cursor"); cursor != "" {
		after, afterDid, ok := unpackListReposCursor(cursor)
		if !ok {
			return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": "Malformed cursor"})
		}
		query += " WHERE (created_at, did) > (?, ?)"
		params = append(params, after, afterDid)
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
		cursor = to.StringPtr(packListReposCursor(last.CreatedAt, last.Did))
	}

	return e.JSON(200, ComAtprotoSyncListReposResponse{
		Cursor: cursor,
		Repos:  items,
	})
}
