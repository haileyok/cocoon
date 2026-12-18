package server

import (
	"context"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/models"
)

const (
	sessionPruneInterval = time.Hour
	// sessionPruneBatchSize is the most rows one statement deletes.
	sessionPruneBatchSize = 500
	// lostTokensPage is how many refresh tokens pruneLostRefreshTokens reads at once,
	// and how many app passwords pruneLostAppPasswords.
	lostTokensPage = 1000
)

// sessionPruneRoutine deletes expired sessions. Most end that way: people
// uninstall an app or clear a browser more often than they sign out.
func (s *Server) sessionPruneRoutine(ctx context.Context) {
	ticker := time.NewTicker(sessionPruneInterval)
	defer ticker.Stop()
	if n, err := s.pruneLostRefreshTokens(ctx); err != nil && ctx.Err() == nil {
		s.logger.Error("pruning refresh tokens without a session", "error", err)
	} else if n > 0 {
		s.logger.Info("pruned refresh tokens without a session", "count", n)
	}
	if n, err := s.pruneLostAppPasswords(ctx); err != nil && ctx.Err() == nil {
		s.logger.Error("pruning app passwords without an account", "error", err)
	} else if n > 0 {
		s.logger.Info("pruned app passwords without an account", "count", n)
	}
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
// of them is cut short. The one that was never used goes with it.
func (s *Server) pruneSessions(ctx context.Context, now time.Time) (int64, error) {
	var tokens int64
	total, err := deleteInSteps(ctx, s.db, sessionPruneBatchSize, func(tx *db.DB, n int) (int64, error) {
		var ended []models.Session
		if err := tx.Raw(ctx, "DELETE FROM sessions WHERE expires_at < ? AND id IN (SELECT id FROM sessions WHERE expires_at < ? LIMIT ?) RETURNING id, did", nil,
			now.UTC(), now.UTC(), n).Scan(&ended).Error; err != nil {
			return 0, err
		}
		for _, sess := range ended {
			n, err := tx.Do(ctx, "DELETE FROM session_refresh_tokens WHERE did = ? AND session_id = ?", sess.Did, sess.ID)
			if err != nil {
				return 0, err
			}
			tokens += n
		}
		return int64(len(ended)), nil
	})
	total += tokens
	if err != nil {
		return total, err
	}
	for _, t := range []struct {
		table, key, expired string
		cutoff              time.Time
	}{
		{"session_refresh_tokens", "id", "next_id IS NOT NULL AND expires_at < ?", now.UTC()},
		// The tables of earlier versions; see models.Token.
		{"refresh_tokens", "token", "expires_at < ?", legacyExpiryCutoff(now)},
		{"tokens", "token", "expires_at < ?", legacyExpiryCutoff(now)},
	} {
		query := "DELETE FROM " + t.table + " WHERE " + t.expired + " AND " + t.key +
			" IN (SELECT " + t.key + " FROM " + t.table + " WHERE " + t.expired + " LIMIT ?)"
		n, err := deleteInSteps(ctx, s.db, sessionPruneBatchSize, func(tx *db.DB, n int) (int64, error) {
			res := tx.Exec(ctx, query, nil, t.cutoff, t.cutoff, n)
			return res.RowsAffected, res.Error
		})
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

// pruneLostRefreshTokens deletes the refresh tokens whose session is gone, and returns how
// many sessions that was. pruneSessions wouldn't find them if they were never used. This
// version deletes a session together with its tokens, so it is enough to look once after
// a start.
func (s *Server) pruneLostRefreshTokens(ctx context.Context) (int64, error) {
	var total int64
	var last models.SessionRefreshToken
	for {
		// In the order of an index that has both columns.
		var page []struct {
			Did, SessionID string
			Lost           bool
		}
		if err := s.db.Raw(ctx, "SELECT did, session_id, NOT EXISTS (SELECT 1 FROM sessions s WHERE s.id = t.session_id) AS lost "+
			"FROM session_refresh_tokens t WHERE (did, session_id) > (?, ?) ORDER BY did, session_id LIMIT ?", nil,
			last.Did, last.SessionID, lostTokensPage).Scan(&page).Error; err != nil {
			return total, err
		}
		if len(page) == 0 {
			return total, nil
		}
		last.Did, last.SessionID = page[len(page)-1].Did, page[len(page)-1].SessionID
		n, err := deleteInSteps(ctx, s.db, sessionPruneBatchSize, func(tx *db.DB, n int) (int64, error) {
			done := int64(0)
			for ; len(page) > 0 && done < int64(n); page = page[1:] {
				if !page[0].Lost {
					continue
				}
				if _, err := tx.Do(ctx, "DELETE FROM session_refresh_tokens WHERE did = ? AND session_id = ? AND NOT EXISTS (SELECT 1 FROM sessions WHERE id = ?)",
					page[0].Did, page[0].SessionID, page[0].SessionID); err != nil {
					return done, err
				}
				done++
			}
			return done, nil
		})
		if total += n; err != nil {
			return total, err
		}
	}
}

// pruneLostAppPasswords deletes the app passwords whose account is gone, and returns how
// many that was. Only a version that didn't know of them leaves some, when it deletes an
// account, so it is enough to look once after a start. They are of no use to anyone
// until then: signing in begins with the account, and one that is made again with that
// DID starts without them.
func (s *Server) pruneLostAppPasswords(ctx context.Context) (int64, error) {
	var total int64
	var last models.AppPassword
	for {
		var page []struct {
			Did, Name string
			Lost      bool
		}
		if err := s.db.Raw(ctx, "SELECT did, name, NOT EXISTS (SELECT 1 FROM repos r WHERE r.did = p.did) AS lost "+
			"FROM app_passwords p WHERE (did, name) > (?, ?) ORDER BY did, name LIMIT ?", nil,
			last.Did, last.Name, lostTokensPage).Scan(&page).Error; err != nil {
			return total, err
		}
		if len(page) == 0 {
			return total, nil
		}
		last.Did, last.Name = page[len(page)-1].Did, page[len(page)-1].Name
		for _, p := range page {
			if !p.Lost {
				continue
			}
			n, err := s.db.Do(ctx, "DELETE FROM app_passwords WHERE did = ? AND name = ? AND NOT EXISTS (SELECT 1 FROM repos WHERE did = ?)", p.Did, p.Name, p.Did)
			if total += n; err != nil {
				return total, err
			}
		}
	}
}
