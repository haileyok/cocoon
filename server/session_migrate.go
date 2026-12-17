package server

import (
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// migrateSessions copies the sessions of earlier versions, whose tables hold
// every token whole, to the tables that hold sessions now, so that nobody is
// signed out by the upgrade. Tokens issued together shared one jti, which
// becomes the session's ID. A copy keeps its expiry until its first refresh.
//
// The old rows stay, in case of a rollback, and they decide. Nothing tells
// whether the earlier version has been back since the last start, so every
// start forgets the copies that are still marked Legacy and makes them afresh.
// That picks up sessions begun during a rollback, and drops those that ended
// then. It is safe because this version leaves no row behind for a session
// that it has ended or refreshed (see deleteLegacyTokens).
//
// Forgetting comes first, and by itself: if copying fails people have to sign in
// again, but no session outlives its end. That error is errSessionsNotCopied.
// After any other a server must not start.
//
// Only a server that is about to serve may run this. Beside one that is serving
// it would undo sign-outs.
func migrateSessions(gdb *gorm.DB, now time.Time) error {
	err := gdb.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("DELETE FROM session_refresh_tokens WHERE session_id IN (SELECT id FROM sessions WHERE legacy = ?)", true).Error; err != nil {
			return err
		}
		if err := tx.Exec("DELETE FROM sessions WHERE legacy = ?", true).Error; err != nil {
			return err
		}
		// Nor does the earlier version know of app passwords, if it deleted an
		// account.
		return tx.Exec("DELETE FROM app_passwords WHERE NOT EXISTS (SELECT 1 FROM repos r WHERE r.did = app_passwords.did)").Error
	})
	if err != nil {
		return err
	}
	err = gdb.Transaction(func(tx *gorm.DB) error {
		// Refresh tokens first: a session that has one lasts longer than its
		// access token.
		if err := copyLegacyRefreshTokens(tx, now); err != nil {
			return fmt.Errorf("copying refresh tokens: %w", err)
		}
		if err := copyLegacyAccessTokens(tx, now); err != nil {
			return fmt.Errorf("copying access tokens: %w", err)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("%w: %w", errSessionsNotCopied, err)
	}
	return nil
}

var errSessionsNotCopied = errors.New("the sessions of an earlier version were not copied, so people have to sign in again")

const legacyTokenPage = 1000

// legacyExpiryCutoff is a time by which a row in the old tables has expired
// for certain. SQLite compares times as text, and those have the UTC offset
// the server had when it wrote them.
func legacyExpiryCutoff(now time.Time) time.Time { return now.UTC().Add(-24 * time.Hour) }

func copyLegacyRefreshTokens(tx *gorm.DB, now time.Time) error {
	for after := ""; ; {
		var rows []struct {
			models.RefreshToken
			Access string
		}
		if err := tx.Raw(`SELECT r.*, COALESCE((SELECT MIN(t.token) FROM tokens t WHERE t.refresh_token = r.token), '') AS access
			FROM refresh_tokens r WHERE r.expires_at > ? AND r.token > ? ORDER BY r.token LIMIT ?`,
			legacyExpiryCutoff(now), after, legacyTokenPage).Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		after = rows[len(rows)-1].Token

		var sessions []models.Session
		var tokens []models.SessionRefreshToken
		for _, r := range rows {
			id, _ := legacyTokenClaims(r.Token)
			_, scope := legacyTokenClaims(r.Access)
			// A taken-down account's restricted session can't be refreshed.
			if id == "" || scope == takendownScope || !now.Before(r.ExpiresAt) {
				continue
			}
			sessions = append(sessions, models.Session{
				ID: id, Did: r.Did, SessionVersion: r.SessionVersion, Scope: accessScope, Legacy: true,
				CreatedAt: r.CreatedAt.UTC(), ExpiresAt: r.ExpiresAt.UTC(),
			})
			tokens = append(tokens, models.SessionRefreshToken{
				ID: id, SessionID: id, Did: r.Did,
				CreatedAt: r.CreatedAt.UTC(), ExpiresAt: r.ExpiresAt.UTC(),
			})
		}
		if err := insertNew(tx, sessions); err != nil {
			return err
		}
		if err := insertNew(tx, tokens); err != nil {
			return err
		}
	}
}

func copyLegacyAccessTokens(tx *gorm.DB, now time.Time) error {
	for after := ""; ; {
		var rows []models.Token
		if err := tx.Raw("SELECT * FROM tokens WHERE expires_at > ? AND token > ? ORDER BY token LIMIT ?",
			legacyExpiryCutoff(now), after, legacyTokenPage).Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		after = rows[len(rows)-1].Token

		var sessions []models.Session
		for _, r := range rows {
			id, scope := legacyTokenClaims(r.Token)
			if id == "" || !now.Before(r.ExpiresAt) {
				continue
			}
			sessions = append(sessions, models.Session{
				ID: id, Did: r.Did, SessionVersion: r.SessionVersion, Scope: scope, Legacy: true,
				CreatedAt: r.CreatedAt.UTC(), ExpiresAt: r.ExpiresAt.UTC(),
			})
		}
		if err := insertNew(tx, sessions); err != nil {
			return err
		}
	}
}

func insertNew[T any](tx *gorm.DB, rows []T) error {
	if len(rows) == 0 {
		return nil
	}
	return tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&rows).Error
}

// legacyTokenClaims reads a stored token. This server signed it before it
// stored it, so there is nothing to verify.
func legacyTokenClaims(token string) (jti, scope string) {
	claims := jwt.MapClaims{}
	if _, _, err := new(jwt.Parser).ParseUnverified(token, claims); err != nil {
		return "", ""
	}
	jti, _ = claims["jti"].(string)
	scope, _ = claims["scope"].(string)
	return jti, scope
}
