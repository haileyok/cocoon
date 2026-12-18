package server

import (
	"bytes"
	"context"
	"errors"

	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// tokenSigner is what a service token needs of the account that it speaks for.
type tokenSigner struct {
	did string
	key []byte // as in models.Repo's SigningKey
}

func signerOf(r *models.RepoActor) tokenSigner {
	return tokenSigner{did: r.Repo.Did, key: r.SigningKey}
}

// passedOnAccount is the account of a request on proxyRoute, all that passing one
// on takes. These are the most frequent requests, so the rest of the account isn't
// read for them, in particular the preferences and the handle, which is in another
// table. It is a type of its own so that nothing can take what wasn't read for
// something that the account doesn't have.
type passedOnAccount struct {
	tokenSigner
	agent bool // see isAgentRepo
}

var (
	passedOnBySessionQuery = sqliteread.NewQuery(`SELECT r.did, r.signing_key, r.agent, r.session_version FROM sessions s
		JOIN repos r ON r.did = s.did AND r.session_version = s.session_version
		WHERE s.id = ? AND s.did = ?`)
	passedOnByDidQuery = sqliteread.NewQuery("SELECT did, signing_key, agent, session_version FROM repos WHERE did = ?")
)

// readPassedOn returns the account of the one row that q returns and its session
// version, or gorm.ErrRecordNotFound.
func (s *Server) readPassedOn(ctx context.Context, q *sqliteread.Query, args ...any) (*passedOnAccount, int64, error) {
	rows, err := s.db.ReadAll(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, 0, gorm.ErrRecordNotFound
	}
	did, key := rows.String(), bytes.Clone(rows.Bytes())
	agent := rows.Bool()
	return &passedOnAccount{tokenSigner{did, key}, agent}, rows.Int(), nil
}

// The account of an authenticated request, its "repo", is a *passedOnAccount on
// proxyRoute and a *models.RepoActor on every other route.

// sessionAccountFor returns that of the account that a session token acts for,
// or errSessionEnded.
func (s *Server) sessionAccountFor(e echo.Context, claims *sessionClaims) (any, error) {
	ctx := e.Request().Context()
	switch e.Path() {
	case proxyRoute:
	case getSessionRoute:
		return s.readSessionAccount(ctx, authenticatorBySessionQuery, claims)
	default:
		return s.sessionAccount(ctx, claims)
	}
	acct, _, err := s.readPassedOn(ctx, passedOnBySessionQuery, claims.SessionID, claims.Did)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, errSessionEnded
	}
	return acct, err
}

// accountFor returns that of the account did, and its session version.
func (s *Server) accountFor(e echo.Context, did string) (any, int64, error) {
	ctx := e.Request().Context()
	if e.Path() == proxyRoute {
		return s.readPassedOn(ctx, passedOnByDidQuery, did)
	}
	q := accountByDidQuery
	if e.Path() == getSessionRoute {
		q = authenticatorByDidQuery
	}
	acct, err := s.readAccount(ctx, q, did)
	if err != nil {
		return nil, 0, err
	}
	return acct, acct.SessionVersion, nil
}

// requestSigner returns whose service token goes with a request that is passed
// on, if it is anybody's.
func requestSigner(e echo.Context) (tokenSigner, bool) {
	switch a := e.Get("repo").(type) {
	case *models.RepoActor:
		return signerOf(a), true
	case *passedOnAccount:
		return a.tokenSigner, true
	}
	return tokenSigner{}, false
}

// isAgentRequest is isAgentRepo for the account of a request.
func isAgentRequest(e echo.Context) bool {
	switch a := e.Get("repo").(type) {
	case *models.RepoActor:
		return isAgentRepo(&a.Repo)
	case *passedOnAccount:
		return a.agent
	}
	return false
}
