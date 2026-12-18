package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos/cbor"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// carType is the media type of a CAR.
const carType = "application/vnd.ipld.car"

// repoReaderKey is the echo context key of the request's repoReader.
const repoReaderKey = "repoReader"

// repoReader is the account that a sync read is signed in as.
type repoReader struct{ did string }

// isSyncRead tells the reads of com.atproto.sync from those of com.atproto.repo.
func isSyncRead(e echo.Context) bool {
	return strings.HasPrefix(e.Request().URL.Path, "/xrpc/com.atproto.sync.")
}

// handleRepoReadMiddleware is the optional authentication of the reads that
// anyone may make. It only finds out who asks; repoForRead decides what they
// may read. As in the reference (authorizationOrAdminTokenOptional), it is for
// the sync methods, and credentials that are sent have to be good even where
// none are needed. The repo methods ignore any there. Here repoForRead looks at
// the admin's.
func (s *Server) handleRepoReadMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	session := s.handleLegacySessionMiddleware(s.handleOauthSessionMiddleware(func(e echo.Context) error {
		// Only an account's own session, not a token it signed for a service.
		if isPasswordSession(e) || e.Get("credentialKind") == credentialOAuth {
			did, _ := e.Get("did").(string)
			e.Set(repoReaderKey, repoReader{did: did})
		}
		return next(e)
	}))
	return func(e echo.Context) error {
		if !isSyncRead(e) {
			return next(e)
		}
		setAuthHeaders(e)
		scheme, _, err := parseAuthorization(e.Request())
		if err != nil {
			return xrpc.Write(e, err)
		}
		switch scheme {
		case "":
			return next(e)
		case schemeBasic:
			if err := s.requireAdmin(e); err != nil {
				return xrpc.Write(e, err)
			}
			return next(e)
		case schemeBearer, schemeDPoP:
			return session(e)
		}
		return xrpc.InvalidToken(e, "Unsupported authorization type: "+scheme)
	}
}

// readerIsOperator reports whether a request is the admin's, and keeps the
// answer to one out of shared caches. The error is the 429 for an address that
// has guessed at the password too often. The operator may look at a single
// record or blob that is taken down, in getRecord and getBlob, to review it. The
// reference shows those to nobody.
func (s *Server) readerIsOperator(e echo.Context) (bool, error) {
	switch s.adminLogin(e) {
	case adminAccepted:
		setAuthHeaders(e)
		return true, nil
	case adminBlocked:
		return false, errRateLimited()
	}
	return false, nil
}

// servedRepo is what the read handlers need to know about an account.
type servedRepo struct {
	Did         string
	Handle      string
	Rev         string
	Root        []byte // empty for an account without a commit
	SinceFloor  string
	Deactivated bool
	TakedownRef *string
}

// Status is the account's status, as models.Repo reports it.
func (r *servedRepo) Status() *string {
	return (&models.Repo{Deactivated: r.Deactivated, TakedownRef: r.TakedownRef}).Status()
}

// errNoRepoRoot is an account that has no commit yet.
var errNoRepoRoot = errors.New("repo has no root")

// head is the repo's latest commit, or errNoRepoRoot.
func (r *servedRepo) head() (cbor.CID, error) {
	if len(r.Root) == 0 {
		return cbor.CID{}, errNoRepoRoot
	}
	c, err := repoRootCID(r.Root)
	if err != nil {
		return cbor.CID{}, fmt.Errorf("parsing the root of %s: %w", r.Did, err)
	}
	return c, nil
}

// getServedRepo reads the account with the DID, whatever its status, or
// returns gorm.ErrRecordNotFound.
func (s *Server) getServedRepo(ctx context.Context, did string) (*servedRepo, error) {
	rows, err := s.db.ReadAll(ctx, servedRepoQuery, did)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, gorm.ErrRecordNotFound
	}
	return &servedRepo{
		Did:         rows.String(),
		Handle:      rows.String(),
		Rev:         rows.String(),
		Root:        bytes.Clone(rows.Bytes()),
		SinceFloor:  rows.String(),
		Deactivated: rows.Bool(),
		TakedownRef: rows.StringPtr(),
	}, nil
}

var servedRepoQuery = sqliteread.NewQuery(`SELECT r.did, a.handle, r.rev, r.root, r.since_floor, r.deactivated, r.takedown_ref
	FROM repos r LEFT JOIN actors a ON a.did = r.did WHERE r.did = ?`)

// hostedRepo returns the account that ident, a DID or a handle, names, whatever
// its status, or the error to answer with.
func (s *Server) hostedRepo(ctx context.Context, ident string) (*servedRepo, error) {
	var repo *servedRepo
	did, err := s.resolveRepoIdent(ctx, ident)
	if err == nil {
		repo, err = s.getServedRepo(ctx, did)
	}
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound), errors.Is(err, errInvalidRepoIdent):
		return nil, xrpc.NewError(http.StatusBadRequest, "RepoNotFound", "Could not find repo for DID: "+ident)
	case err != nil:
		return nil, xrpc.ErrInternal(fmt.Errorf("looking up repo: %w", err))
	}
	return repo, nil
}

// repoForRead is hostedRepo for a request that reads the account's data. It is
// the one place that decides whether it may: an inactive account is hidden from
// everyone but the admin and, on sync reads, itself, so that its owner can
// still export it to move elsewhere (the reference's assertRepoAvailability).
//
// Through the repo methods the admin reads only an account that is taken down,
// so that its records can be reviewed. The reference has no admin there.
func (s *Server) repoForRead(e echo.Context, ident string) (*servedRepo, error) {
	repo, err := s.hostedRepo(e.Request().Context(), ident)
	if err != nil {
		return nil, err
	}
	takenDown := repo.TakedownRef != nil
	if !takenDown && !repo.Deactivated || e.Get(repoReaderKey) == (repoReader{did: repo.Did}) {
		return repo, nil
	}
	if takenDown || isSyncRead(e) {
		operator, err := s.readerIsOperator(e)
		if err != nil {
			return nil, err
		}
		if operator {
			return repo, nil
		}
	}
	if takenDown {
		return nil, xrpc.NewError(http.StatusBadRequest, "RepoTakendown", "Repo has been takendown: "+ident)
	}
	return nil, xrpc.NewError(http.StatusBadRequest, "RepoDeactivated", "Repo has been deactivated: "+ident)
}

// isRepoUnavailable reports whether err is repoForRead's refusal, rather than
// a failure to find out.
func isRepoUnavailable(err error) bool {
	var xe *xrpc.Error
	return errors.As(err, &xe) && xe.Status == http.StatusBadRequest
}
