package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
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
	// sessionExpiryMargin is how much later than its last token a session expires.
	// So its row and its index are written once in that time, not at each refresh.
	sessionExpiryMargin = 24 * time.Hour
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

// risingID returns a UUID that comes after those before it. So all that are new
// go to the last page of an index, where random ones each write another page.
func risingID() string { return uuid.Must(uuid.NewV7()).String() }

// createSessionWithDB is createSession in the caller's transaction.
func (s *Server) createSessionWithDB(ctx context.Context, database *db.DB, repo *models.Repo) (*Session, error) {
	return s.beginSession(ctx, database, repo, accessScope, nil)
}

// beginSession starts a session and signs its first tokens. If it is with an
// app password that has just been revoked, it returns errAppPasswordRevoked.
func (s *Server) beginSession(ctx context.Context, database *db.DB, repo *models.Repo, scope string, app *models.AppPassword) (*Session, error) {
	now := time.Now().UTC()
	sess := models.Session{
		ID:             risingID(),
		Did:            repo.Did,
		SessionVersion: repo.SessionVersion,
		Scope:          scope,
		CreatedAt:      now,
		ExpiresAt:      now.Add(refreshTokenLifetime + sessionExpiryMargin),
	}
	refresh := models.SessionRefreshToken{
		ID:        risingID(),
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

// sessionBytes is roughly what a refresh writes.
const sessionBytes = 500

// refreshSession exchanges a refresh token. It returns errSessionEnded if the
// token or its session is gone.
//
// Nothing is lost if the answer never reaches the client, or if signing it
// fails: the same refresh token can be exchanged again.
func (s *Server) refreshSession(ctx context.Context, claims *sessionClaims) (*Session, error) {
	sess := models.Session{ID: claims.SessionID, Did: claims.Did}
	var now time.Time
	var nextID string
	exchange := func(ctx context.Context, tx *db.DB) (err error) {
		now = time.Now().UTC() // it may have waited
		sess.Scope, nextID, err = exchangeRefreshToken(ctx, tx, claims, now)
		return err
	}
	var err error
	if claims.legacy {
		// Reads all tokens that an earlier version stored for the account.
		err = s.db.Transaction(ctx, func(tx *db.DB) error { return exchange(ctx, tx) })
	} else {
		err = s.evtpersister.storeShared(ctx, sessionBytes, exchange)
	}
	if err != nil {
		return nil, err
	}
	if nextID == "" {
		return nil, errSessionEnded
	}
	tokens, err := s.signSessionTokens(&sess, nextID, now)
	if err != nil {
		return nil, err
	}
	s.rememberTokens(tokens)
	return tokens, nil
}

// rememberTokens spares the check of the signature when tokens come back that this
// server has just signed. Only that: whether they still count is asked each time. Even
// so, it is for tokens of a session that is stored by now.
func (s *Server) rememberTokens(tokens *Session) {
	if s.config.SessionHS256 {
		return // looking these up would save a microsecond at most
	}
	s.sessionSigs.Add(s.sessionSignature(tokens.AccessToken))
	s.refreshSigs.Add(s.sessionSignature(tokens.RefreshToken))
}

const (
	// liveSession takes a session's ID and twice its account's DID.
	liveSession = "FROM sessions WHERE id = ? AND did = ? AND session_version = (SELECT session_version FROM repos WHERE did = ?)"
	// scopeAndDue is a session's scope, after a 1 if its row is due to be written and a 0 if
	// it isn't. It takes the time that the session must not expire before.
	scopeAndDue = "CASE WHEN expires_at < ? OR legacy THEN '1' ELSE '0' END || scope"

	// useRefreshTokenSQL makes the decision and the change in one go.
	useRefreshTokenSQL = "UPDATE session_refresh_tokens SET next_id = ?, expires_at = CASE WHEN expires_at < ? THEN expires_at ELSE ? END " +
		"WHERE id = ? AND session_id = ? AND next_id IS NULL AND expires_at > ? AND EXISTS (SELECT 1 " + liveSession + ") " +
		"RETURNING (SELECT " + scopeAndDue + " FROM sessions WHERE id = session_refresh_tokens.session_id)"
	usedRefreshTokenSQL = "SELECT next_id FROM session_refresh_tokens WHERE id = ? AND session_id = ? AND next_id IS NOT NULL AND expires_at > ?"
	addRefreshTokenSQL  = "INSERT INTO session_refresh_tokens (id, session_id, did, created_at, expires_at) VALUES (?, ?, ?, ?, ?)"
)

// exchangeRefreshToken returns the session's scope and the ID of the token that
// comes after the one in claims, or two empty strings if that one or its session
// is gone.
//
// Anybody with an old token can be refused, so that is not an error, which would undo
// what else is in the transaction. It changes nothing then. And it depends on nothing but
// its arguments and the database, so it can run again.
func exchangeRefreshToken(ctx context.Context, tx *db.DB, claims *sessionClaims, now time.Time) (scope, nextID string, err error) {
	session := []any{claims.SessionID, claims.Did, claims.Did}
	last := now.Add(refreshTokenLifetime) // when the next token expires
	if tx.Client().Name() != "sqlite" {
		// This lock makes requests for one session take turns from here on,
		// refreshes and sign-outs alike. SQLite has one writer anyway.
		if live, err := tx.Strings(ctx, "SELECT scope "+liveSession+" FOR UPDATE", session...); err != nil || len(live) == 0 {
			return "", "", err
		}
	}
	nextID = risingID()
	grace := now.Add(refreshGracePeriod)
	found, err := tx.Strings(ctx, useRefreshTokenSQL, append(append([]any{nextID, grace, grace, claims.TokenID, claims.SessionID, now}, session...), last)...)
	if err != nil {
		return "", "", err
	}
	if len(found) > 0 {
		if _, err := tx.Do(ctx, addRefreshTokenSQL, nextID, claims.SessionID, claims.Did, now, last); err != nil {
			return "", "", err
		}
		if claims.legacy {
			if err := deleteLegacyTokens(ctx, tx, claims.Did, claims.SessionID); err != nil {
				return "", "", err
			}
		}
	} else {
		// Used before? Then it leads to the same token again.
		used, err := tx.Strings(ctx, usedRefreshTokenSQL, claims.TokenID, claims.SessionID, now)
		if err != nil || len(used) == 0 {
			return "", "", err
		}
		nextID = used[0]
		if found, err = tx.Strings(ctx, "SELECT "+scopeAndDue+" "+liveSession, append([]any{last}, session...)...); err != nil || len(found) == 0 {
			return "", "", err
		}
	}
	if found[0][0] == '1' {
		if _, err := tx.Do(ctx, "UPDATE sessions SET expires_at = ?, legacy = ? WHERE id = ?", last.Add(sessionExpiryMargin), false, claims.SessionID); err != nil {
			return "", "", err
		}
	}
	return found[0][1:], nextID, nil
}

// endSession ends the session a token belongs to, with every other token
// issued for it. Ending one that is already over changes nothing.
func (s *Server) endSession(ctx context.Context, claims *sessionClaims) error {
	end := func(ctx context.Context, tx *db.DB) error {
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
	}
	if claims.legacy {
		// Reads all tokens that an earlier version stored for the account.
		return s.db.Transaction(ctx, func(tx *db.DB) error { return end(ctx, tx) })
	}
	return s.evtpersister.storeShared(ctx, 0, end)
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
	return s.readSessionAccount(ctx, accountBySessionQuery, claims)
}

// readSessionAccount is sessionAccount with one of the queries for accountBySession.
func (s *Server) readSessionAccount(ctx context.Context, q accountQuery, claims *sessionClaims) (*models.RepoActor, error) {
	repo, err := s.readAccount(ctx, q, claims.SessionID, claims.Did)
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
	claims := issuedClaims{
		Audience:  s.config.Did,
		ExpiresAt: now.Add(accessTokenLifetime).Unix(),
		IssuedAt:  now.Unix(),
		Scope:     sess.Scope,
		SessionID: sess.ID,
		Subject:   sess.Did,
	}
	access, err := s.signToken(claims)
	if err != nil {
		return nil, err
	}
	claims.ExpiresAt = now.Add(refreshTokenLifetime).Unix()
	claims.Scope = refreshScope
	claims.TokenID = refreshID
	refresh, err := s.signToken(claims)
	if err != nil {
		return nil, err
	}
	return &Session{AccessToken: access, RefreshToken: refresh}, nil
}

// issuedClaims is what a session token says, in the order of the names.
type issuedClaims struct {
	Audience  string `json:"aud"`
	ExpiresAt int64  `json:"exp"`
	IssuedAt  int64  `json:"iat"`
	TokenID   string `json:"jti,omitempty"`
	Scope     string `json:"scope"`
	SessionID string `json:"sid"`
	Subject   string `json:"sub"`
}

// signToken returns a session token that says c, of the kind that new ones are.
func (s *Server) signToken(c issuedClaims) (string, error) {
	if s.config.SessionHS256 {
		return s.sessionMAC.sign(c)
	}
	header := struct {
		Algorithm string `json:"alg"`
		KeyID     string `json:"kid,omitempty"`
		Type      string `json:"typ"`
	}{Algorithm: jwt.SigningMethodES256.Alg(), Type: "JWT"}
	if c.Scope != refreshScope {
		header.KeyID = s.publicKid
	}
	text, err := jwtText(header, c)
	if err != nil {
		return "", err
	}
	signature, err := jwt.SigningMethodES256.Sign(string(text), s.privateKey)
	if err != nil {
		return "", err
	}
	return string(text) + "." + signature, nil
}

// jwtText returns what is signed of a JWT. jwt.Token wants maps for this, which take
// three times as long to write as structs.
func jwtText(header, claims any) ([]byte, error) {
	var text []byte
	for i, part := range []any{header, claims} {
		b, err := json.Marshal(part)
		if err != nil {
			return nil, err
		}
		if i > 0 {
			text = append(text, '.')
		}
		text = base64.RawURLEncoding.AppendEncode(text, b)
	}
	return text, nil
}

// checkSessionToken checks that this server signed a session token, and returns what
// it says. Whether it has expired, and whether its session still exists, is for the
// caller to ask. When it says it was issued doesn't matter: the clock may have been
// set back since.
//
// The header says which kind of signature to check, but each kind has a key of its own:
// the public key, which anybody can have, never counts as HS256's secret.
func (s *Server) checkSessionToken(token unverifiedToken) (*sessionClaims, error) {
	es256, hs256 := jwt.SigningMethodES256.Alg(), jwt.SigningMethodHS256.Alg()
	claims, alg := jwt.MapClaims(token.claims), token.header["alg"]
	var signature sigmemo.Key
	var isNew bool
	switch alg {
	case hs256:
		if !s.sessionMAC.signed(token.text) {
			return nil, jwt.ErrSignatureInvalid
		}
	case es256:
		signature = s.sessionSignature(token.text)
		if isNew = !s.sessionSigs.Has(signature) && !s.refreshSigs.Has(signature); isNew {
			parser := jwt.Parser{ValidMethods: []string{es256}, SkipClaimsValidation: true}
			claims = jwt.MapClaims{}
			if _, err := parser.ParseWithClaims(token.text, claims, func(*jwt.Token) (any, error) { return s.privateKey.Public(), nil }); err != nil {
				return nil, err
			}
		}
	default:
		return nil, errors.New("a token with another kind of signature")
	}
	if claims["aud"] != s.config.Did {
		return nil, errors.New("a session token for another server")
	}
	c, err := sessionClaimsFrom(claims)
	if err != nil {
		return nil, err
	}
	if alg == hs256 && token.header["typ"] != sessionTyp(c.Scope) {
		return nil, errors.New("a session token whose type doesn't fit its scope")
	}
	if isNew && !c.isRefresh() { // a refresh token hardly comes twice
		s.sessionSigs.Add(signature)
	}
	return c, nil
}

// sessionTyp is the type that the reference gives a session token with this scope. Here
// only those signed with HS256 have it in their header.
func sessionTyp(scope any) string {
	if scope == refreshScope {
		return "refresh+jwt"
	}
	return "at+jwt"
}

// sessionSignature stands for the ES256 signature of a session token by this server.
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
