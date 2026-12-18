package server

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/oauth/scopes"
)

const (
	// maxLexicons and maxLexiconBytes are the most that lexiconStore keeps.
	maxLexicons     = 1000
	maxLexiconBytes = 16 << 20
	// maxLexiconSize is the largest it keeps. The largest that is known
	// (app.bsky.authFullApp) has 6.6 KB.
	maxLexiconSize = 128 << 10
	// maxTokenLexicons is how many a single token can have kept.
	maxTokenLexicons = 20
	// lexiconUsedAgain is how old used_at gets while a lexicon is in use.
	lexiconUsedAgain = 24 * time.Hour
)

var (
	lexiconQuery     = sqliteread.NewQuery("SELECT document FROM lexicons WHERE nsid = ?")
	lexiconUsedQuery = sqliteread.NewQuery("SELECT 1 FROM lexicons WHERE nsid = ? AND used_at > ?")
)

// dropLexicons deletes what is over a number and a size in all. It goes by the place
// that each has among those of its account, the last used first, so the account with the
// most loses its oldest.
const dropLexicons = `DELETE FROM lexicons WHERE nsid IN (SELECT nsid FROM (
	SELECT nsid, row_number() OVER w AS n, sum(size) OVER w AS bytes FROM (
		SELECT nsid, used_at, length(document) AS size, row_number() OVER (PARTITION BY did ORDER BY used_at DESC, nsid) AS place FROM lexicons
	) AS a WINDOW w AS (ORDER BY place, used_at DESC, nsid)
) AS b WHERE n > ? OR bytes > ?)`

// lexiconStore keeps lexicons in the database. Anybody can have a name looked up, so
// only a token gets a new one in.
type lexiconStore struct{ s *Server }

var _ scopes.LexiconStore = lexiconStore{}

func (l lexiconStore) Has(ctx context.Context, nsid string) bool {
	return l.find(ctx, lexiconUsedQuery, nsid, 0) != ""
}

func (l lexiconStore) Last(ctx context.Context, nsid string, err error) string {
	doc := l.find(ctx, lexiconQuery, nsid)
	if doc != "" {
		l.s.logger.Warn("a lexicon can't be looked up, using the last good one", "nsid", nsid, "error", err)
	}
	return doc
}

func (l lexiconStore) Replace(ctx context.Context, nsid, doc string) {
	if kept := l.find(ctx, lexiconQuery, nsid); kept == "" || kept == doc {
		return
	}
	l.write(ctx, nsid, doc, func(ctx context.Context, tx *db.DB) error {
		if len(doc) > maxLexiconSize {
			_, err := tx.Do(ctx, "DELETE FROM lexicons WHERE nsid = ?", nsid)
			return err
		}
		if _, err := tx.Do(ctx, "UPDATE lexicons SET document = ? WHERE nsid = ?", []byte(doc), nsid); err != nil {
			return err
		}
		_, err := tx.Do(ctx, dropLexicons, maxLexicons, maxLexiconBytes)
		return err
	})
}

func (l lexiconStore) Keep(ctx context.Context, did, nsid, doc string) {
	now := time.Now()
	if len(doc) > maxLexiconSize || l.find(ctx, lexiconUsedQuery, nsid, now.Add(-lexiconUsedAgain).Unix()) != "" {
		return
	}
	l.write(ctx, nsid, doc, func(ctx context.Context, tx *db.DB) error {
		// Only Replace changes the document: this one can be some minutes old.
		if n, err := tx.Do(ctx, "UPDATE lexicons SET used_at = ? WHERE nsid = ?", now.Unix(), nsid); err != nil || n > 0 {
			return err
		}
		if _, err := tx.Do(ctx, "INSERT INTO lexicons (nsid, did, used_at, document) VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING", nsid, did, now.Unix(), []byte(doc)); err != nil {
			return err
		}
		_, err := tx.Do(ctx, dropLexicons, maxLexicons, maxLexiconBytes)
		return err
	})
}

// find is the first column of q's row, or "".
func (l lexiconStore) find(ctx context.Context, q *sqliteread.Query, args ...any) string {
	rows, err := l.s.db.ReadAll(ctx, q, args...)
	if err != nil {
		l.failed(ctx, "error reading a lexicon", args[0].(string), err)
		return ""
	}
	defer rows.Close()
	if !rows.Next() {
		return ""
	}
	return rows.String()
}

func (l lexiconStore) write(ctx context.Context, nsid, doc string, write func(context.Context, *db.DB) error) {
	if err := l.s.evtpersister.storeShared(ctx, len(doc), write); err != nil {
		l.failed(ctx, "error storing a lexicon", nsid, err)
	}
}

func (l lexiconStore) failed(ctx context.Context, what, nsid string, err error) {
	if ctx.Err() == nil {
		l.s.logger.Error(what, "nsid", nsid, "error", err)
	}
}

// keepLexicons keeps the lexicons that a token for did was issued with: those of the sets
// that were requested, and those of the space types that came of it.
func (s *Server) keepLexicons(ctx context.Context, did, requested, issued string) {
	r, ok := s.scopeResolver.(interface {
		Keep(ctx context.Context, did string, nsids []string)
	})
	if !ok {
		return
	}
	var nsids []string
	for _, raw := range strings.Fields(requested + " " + issued) {
		sc, err := scopes.Parse(raw)
		if err != nil {
			continue
		}
		nsid := ""
		if sc.Resource == scopes.ResourceInclude {
			nsid = sc.Nsid
		} else if sc.Space != nil && sc.Space.Type != "*" {
			nsid = sc.Space.Type
		}
		if nsid != "" && !slices.Contains(nsids, nsid) {
			nsids = append(nsids, nsid)
			if len(nsids) == maxTokenLexicons {
				break
			}
		}
	}
	r.Keep(ctx, did, nsids)
}
