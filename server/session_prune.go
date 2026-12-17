package server

import (
	"context"
	"time"
)

const (
	sessionPruneInterval = time.Hour
	// Each batch is a statement of its own, so a backlog never holds the
	// SQLite write lock for long, and other writes get in between them.
	sessionPruneBatchSize = 500
	sessionPrunePause     = 50 * time.Millisecond
)

// sessionPruneRoutine deletes expired sessions. Most end that way: people
// uninstall an app or clear a browser more often than they sign out.
func (s *Server) sessionPruneRoutine(ctx context.Context) {
	ticker := time.NewTicker(sessionPruneInterval)
	defer ticker.Stop()
	for {
		n, err := s.pruneSessions(ctx, time.Now())
		if n > 0 {
			s.logger.Info("pruned expired sessions and refresh tokens", "count", n)
		}
		if err != nil && ctx.Err() == nil {
			s.logger.Error("pruning expired sessions", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// pruneSessions deletes what expired before now, and returns how many rows
// that was. A session expires no earlier than the last of its tokens, so none
// of them is cut short.
func (s *Server) pruneSessions(ctx context.Context, now time.Time) (int64, error) {
	var total int64
	for _, t := range []struct {
		table, key string
		cutoff     time.Time
	}{
		{"session_refresh_tokens", "id", now.UTC()},
		{"sessions", "id", now.UTC()},
		// The tables of earlier versions; see models.Token.
		{"refresh_tokens", "token", legacyExpiryCutoff(now)},
		{"tokens", "token", legacyExpiryCutoff(now)},
	} {
		query := "DELETE FROM " + t.table + " WHERE expires_at < ? AND " + t.key +
			" IN (SELECT " + t.key + " FROM " + t.table + " WHERE expires_at < ? LIMIT ?)"
		for {
			res := s.db.Exec(ctx, query, nil, t.cutoff, t.cutoff, sessionPruneBatchSize)
			if res.Error != nil {
				return total, res.Error
			}
			total += res.RowsAffected
			if res.RowsAffected < sessionPruneBatchSize {
				break
			}
			select {
			case <-ctx.Done():
				return total, ctx.Err()
			case <-time.After(sessionPrunePause):
			}
		}
	}
	return total, nil
}
