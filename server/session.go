package server

import (
	"context"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/google/uuid"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/sigmemo"
	"github.com/haileyok/cocoon/models"
	"gorm.io/gorm"
)

// Password sessions follow the reference PDS's (account-manager/helpers/auth.ts
// and AccountManager.rotateRefreshToken) in what a client can see: an access
// token lives for its two hours whatever happens to the refresh token it came
// with, and a used refresh token can be used again for a while, giving the same
// next one each time.
//
// They differ in that access tokens are not stateless. Each names its session
// in the sid claim and works only while the session's row exists and matches
// the account's session_version. So signing out, changing the password, taking
// the account down or revoking an app password ends access at once, where the
// reference's tokens run on until they expire.
const (
	accessTokenLifetime  = 2 * time.Hour
	refreshTokenLifetime = 90 * 24 * time.Hour
	// refreshGracePeriod is how long a refresh token can be used again.
	refreshGracePeriod = 2 * time.Hour
)

// The scopes of session tokens, as in the reference PDS's auth-scope.ts.
const (
	accessScope  = "com.atproto.access"
	refreshScope = "com.atproto.refresh"
	// takendownScope marks a taken-down account's restricted access token.
	takendownScope = "com.atproto.takendown"
	// The scopes of a session begun with an app password; see app_password.go.
	appPassScope           = "com.atproto.appPass"
	appPassPrivilegedScope = "com.atproto.appPassPrivileged"
)

// errSessionEnded means a session token is genuine but no longer accepted.
var errSessionEnded = errors.New("session has ended")

// Session is the pair of tokens a client gets.
type Session struct {
	AccessToken  string
	RefreshToken string
}

func (s *Server) createSession(ctx context.Context, repo *models.Repo) (*Session, error) {
	return s.createSessionWithDB(ctx, s.db, repo)
}

// createSessionWithDB is createSession in the caller's transaction.
func (s *Server) createSessionWithDB(ctx context.Context, database *db.DB, repo *models.Repo) (*Session, error) {
	return s.beginSession(ctx, database, repo, accessScope, nil)
}

// beginSession starts a session and signs its first tokens. If it is with an
// app password that has just been revoked, it returns errAppPasswordRevoked.
func (s *Server) beginSession(ctx context.Context, database *db.DB, repo *models.Repo, scope string, app *models.AppPassword) (*Session, error) {
	now := time.Now().UTC()
	sess := models.Session{
		ID:             uuid.NewString(),
		Did:            repo.Did,
		SessionVersion: repo.SessionVersion,
		Scope:          scope,
		CreatedAt:      now,
		ExpiresAt:      now.Add(refreshTokenLifetime),
	}
	refresh := models.SessionRefreshToken{
		ID:        uuid.NewString(),
		SessionID: sess.ID,
		Did:       repo.Did,
		CreatedAt: now,
		ExpiresAt: now.Add(refreshTokenLifetime),
	}
	// As in the reference, a taken-down account's session can't be extended.
	// Its refresh token is only good for signing out.
	if scope == takendownScope {
		sess.ExpiresAt = now.Add(accessTokenLifetime)
	}
	tokens, err := s.signSessionTokens(&sess, refresh.ID, now)
	if err != nil {
		return nil, err
	}
	err = database.Transaction(ctx, func(tx *db.DB) error {
		if app != nil {
			sess.AppPassword = &app.Name
			if err := holdAppPassword(ctx, tx, app); err != nil {
				return err
			}
		}
		if err := tx.Create(ctx, &sess, nil).Error; err != nil {
			return err
		}
		if scope == takendownScope {
			return nil
		}
		return tx.Create(ctx, &refresh, nil).Error
	})
	if err != nil {
		return nil, err
	}
	return tokens, nil
}

// refreshSession exchanges a refresh token. It returns errSessionEnded if the
// token or its session is gone.
//
// Nothing is lost if the answer never reaches the client, or if signing it
// fails: the same refresh token can be exchanged again.
func (s *Server) refreshSession(ctx context.Context, claims *sessionClaims) (*Session, error) {
	now := time.Now().UTC()
	var sess models.Session
	nextID := uuid.NewString()
	err := s.db.Transaction(ctx, func(tx *db.DB) error {
		// Start by writing the session's row. On Postgres its lock makes
		// requests for one session take turns from here on, refreshes and
		// sign-outs alike; SQLite has one writer anyway.
		if err := tx.Raw(ctx, `UPDATE sessions SET expires_at = ?, legacy = ? WHERE id = ? AND did = ?
			AND session_version = (SELECT session_version FROM repos WHERE did = ?) RETURNING *`,
			nil, now.Add(refreshTokenLifetime), false, claims.SessionID, claims.Did, claims.Did).Scan(&sess).Error; err != nil {
			return err
		}
		if sess.ID == "" {
			return errSessionEnded
		}
		var token models.SessionRefreshToken
		if err := tx.Raw(ctx, "SELECT * FROM session_refresh_tokens WHERE id = ? AND session_id = ?",
			nil, claims.TokenID, sess.ID).Scan(&token).Error; err != nil {
			return err
		}
		if token.ID == "" || !now.Before(token.ExpiresAt) {
			return errSessionEnded
		}
		if token.NextID != nil {
			nextID = *token.NextID
			return nil
		}
		expires := now.Add(refreshGracePeriod)
		if token.ExpiresAt.Before(expires) {
			expires = token.ExpiresAt.UTC()
		}
		if err := tx.Exec(ctx, "UPDATE session_refresh_tokens SET next_id = ?, expires_at = ? WHERE id = ?",
			nil, nextID, expires, token.ID).Error; err != nil {
			return err
		}
		if err := tx.Create(ctx, &models.SessionRefreshToken{
			ID:        nextID,
			SessionID: sess.ID,
			Did:       sess.Did,
			CreatedAt: now,
			ExpiresAt: now.Add(refreshTokenLifetime),
		}, nil).Error; err != nil {
			return err
		}
		if !claims.legacy {
			return nil
		}
		return deleteLegacyTokens(ctx, tx, sess.Did, sess.ID)
	})
	if err != nil {
		return nil, err
	}
	return s.signSessionTokens(&sess, nextID, now)
}

// endSession ends the session a token belongs to, with every other token
// issued for it. Ending one that is already over changes nothing.
func (s *Server) endSession(ctx context.Context, claims *sessionClaims) error {
	return s.db.Transaction(ctx, func(tx *db.DB) error {
		if err := tx.Exec(ctx, "DELETE FROM sessions WHERE id = ? AND did = ?", nil, claims.SessionID, claims.Did).Error; err != nil {
			return err
		}
		if err := tx.Exec(ctx, "DELETE FROM session_refresh_tokens WHERE did = ? AND session_id = ?", nil, claims.Did, claims.SessionID).Error; err != nil {
			return err
		}
		if !claims.legacy {
			return nil // the refresh that issued it has deleted them
		}
		return deleteLegacyTokens(ctx, tx, claims.Did, claims.SessionID)
	})
}

// deleteLegacyTokens removes the rows an earlier version keeps for a session,
// when this version has ended or first refreshed it. Left behind, they would
// bring it back: at the next start, which copies what is there (see
// migrateSessions), or after a rollback.
//
// It goes by the ID in the stored tokens. The token in the request may have
// another text than the stored one and still be genuine, because an ECDSA
// signature has two forms, and it may be one whose own row is gone.
func deleteLegacyTokens(ctx context.Context, tx *db.DB, did, sessionID string) error {
	for _, table := range []string{"refresh_tokens", "tokens"} {
		var tokens []string
		if err := tx.Raw(ctx, "SELECT token FROM "+table+" WHERE did = ?", nil, did).Scan(&tokens).Error; err != nil {
			return err
		}
		for _, token := range tokens {
			if id, _ := legacyTokenClaims(token); id != sessionID {
				continue
			}
			if err := tx.Exec(ctx, "DELETE FROM "+table+" WHERE token = ?", nil, token).Error; err != nil {
				return err
			}
		}
	}
	return nil
}

// sessionAccount returns the account an access token acts for, or
// errSessionEnded. It is the one query every request with a session pays for.
func (s *Server) sessionAccount(ctx context.Context, claims *sessionClaims) (*models.RepoActor, error) {
	repo, err := s.readAccount(ctx, accountBySessionQuery, claims.SessionID, claims.Did)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, errSessionEnded
	}
	return repo, err
}

// sessionClaims is what a verified session token says.
type sessionClaims struct {
	Did       string
	Scope     string
	SessionID string
	TokenID   string // refresh tokens only
	ExpiresAt time.Time

	legacy bool // an earlier version issued it
}

func (c *sessionClaims) isRefresh() bool { return c.Scope == refreshScope }

func (s *Server) signSessionTokens(sess *models.Session, refreshID string, now time.Time) (*Session, error) {
	access, err := s.signSessionToken(jwt.MapClaims{
		"scope": sess.Scope,
		"aud":   s.config.Did,
		"sub":   sess.Did,
		"iat":   now.Unix(),
		"exp":   now.Add(accessTokenLifetime).Unix(),
		"sid":   sess.ID,
	})
	if err != nil {
		return nil, err
	}
	refresh, err := s.signSessionToken(jwt.MapClaims{
		"scope": refreshScope,
		"aud":   s.config.Did,
		"sub":   sess.Did,
		"iat":   now.Unix(),
		"exp":   now.Add(refreshTokenLifetime).Unix(),
		"sid":   sess.ID,
		"jti":   refreshID,
	})
	if err != nil {
		return nil, err
	}
	return &Session{AccessToken: access, RefreshToken: refresh}, nil
}

func (s *Server) signSessionToken(claims jwt.MapClaims) (string, error) {
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	if claims["scope"] != refreshScope {
		token.Header["kid"] = s.publicKid
	}
	return token.SignedString(s.privateKey)
}

// parseSessionToken checks that this server signed a session token, and reads
// it. Whether it has expired, and whether its session still exists, is for the
// caller to ask. When it says it was issued doesn't matter: the clock may have
// been set back since.
func (s *Server) parseSessionToken(tokenstr string) (*sessionClaims, error) {
	parser := jwt.Parser{ValidMethods: []string{jwt.SigningMethodES256.Alg()}, SkipClaimsValidation: true}
	signature, claims := s.sessionSignature(tokenstr), jwt.MapClaims{}
	good := s.sessionSigs.Has(signature)
	var err error
	if good {
		_, _, err = parser.ParseUnverified(tokenstr, claims)
	} else {
		_, err = parser.ParseWithClaims(tokenstr, claims, func(*jwt.Token) (any, error) { return s.privateKey.Public(), nil })
	}
	if err != nil {
		return nil, err
	}
	if claims["aud"] != s.config.Did {
		return nil, errors.New("a session token for another server")
	}
	c, err := sessionClaimsFrom(claims)
	if err == nil && !good && !c.isRefresh() { // a refresh token is used once
		s.sessionSigs.Add(signature)
	}
	return c, err
}

// sessionSignature stands for the signature of a session token by this server.
func (s *Server) sessionSignature(tokenstr string) sigmemo.Key {
	return sigmemo.KeyOf("session token", s.publicKid, tokenstr)
}

// errNotSessionToken is for tokens this server signed for something else.
var errNotSessionToken = errors.New("not a session token")

// sessionClaimsFrom reads a session token's claims. Tokens issued before
// sessions had an ID of their own have no sid. They carry the jti of the pair
// they were issued in, which is the ID migrateSessions gives their session.
func sessionClaimsFrom(m jwt.MapClaims) (*sessionClaims, error) {
	// The same key signs OAuth access tokens, which are bound to a DPoP key.
	if m["cnf"] != nil || m["lxm"] != nil {
		return nil, errNotSessionToken
	}
	str := func(name string) string { v, _ := m[name].(string); return v }
	c := &sessionClaims{Did: str("sub"), Scope: str("scope"), SessionID: str("sid"), TokenID: str("jti")}
	if c.SessionID == "" {
		c.SessionID, c.legacy = c.TokenID, true
	}
	exp, ok := m["exp"].(float64)
	if !ok || c.Did == "" || c.SessionID == "" || (c.isRefresh() && c.TokenID == "") {
		return nil, errNotSessionToken
	}
	c.ExpiresAt = time.Unix(int64(exp), 0)
	return c, nil
}
