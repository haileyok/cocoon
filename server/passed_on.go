package server

import (
	"bytes"
	"context"
	"errors"
	"net/http"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// tokenSigner is what a service token needs of the account that it speaks for.
type tokenSigner struct {
	did         string
	key         []byte // as in models.Repo's SigningKey
	deactivated bool
}

func signerOf(r *models.RepoActor) tokenSigner {
	return tokenSigner{did: r.Repo.Did, key: r.SigningKey, deactivated: r.Repo.Deactivated}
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
	passedOnBySessionQuery = sqliteread.NewQuery(`SELECT r.did, r.signing_key, r.deactivated, r.agent, r.session_version FROM sessions s
		JOIN repos r ON r.did = s.did AND r.session_version = s.session_version
		WHERE s.id = ? AND s.did = ?`)
	passedOnByDidQuery = sqliteread.NewQuery("SELECT did, signing_key, deactivated, agent, session_version FROM repos WHERE did = ?")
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
	did, key, deactivated := rows.String(), bytes.Clone(rows.Bytes()), rows.Bool()
	agent := rows.Bool()
	return &passedOnAccount{tokenSigner{did, key, deactivated}, agent}, rows.Int(), nil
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

// checkSigner refuses to pass on a request of an account that has moved away: one
// that is deactivated, and whose DID document names another key than ours. No
// service takes the token that we would sign for it, but an app that is still
// signed in here goes on asking.
//
// That an account is deactivated is not enough. The Bluesky app, for one,
// unregisters from push notifications after it has deactivated an account. The
// reference passes on the requests of either.
//
// This comes before the service is resolved, which may take a request to it.
func (s *Server) checkSigner(e echo.Context) error {
	signer, ok := requestSigner(e)
	if !ok || !signer.deactivated {
		return nil
	}
	// Apps send many requests at once, and one of them going away is not to
	// fail the others.
	ctx := context.WithoutCancel(e.Request().Context())
	found, err, _ := s.signerDocs.Do(signer.did, func() (any, error) { return s.passport.FetchDoc(ctx, signer.did) })
	if err != nil {
		return nil // it may be ours still, and the service will look for itself
	}
	own, err := s.signingKeys.of(signer.did, signer.key)
	if err != nil {
		return err
	}
	named, err := identity.AtprotoSigningKey(signer.did, found.(*identity.DidDoc).VerificationMethods)
	if err == nil && named.Equal(own.PublicKey()) {
		return nil
	}
	return &proxyError{status: http.StatusUnauthorized, name: errAccountDeactivated.name, message: errAccountDeactivated.msg, cause: err}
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
