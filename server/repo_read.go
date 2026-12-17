package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos/cbor"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// carType is the media type of a CAR.
const carType = "application/vnd.ipld.car"

// isAdminBasicAuth reports whether the request carries the admin's basic
// auth credentials. The password is compared in constant time, over SHA-256
// digests so that its length doesn't show either.
func (s *Server) isAdminBasicAuth(e echo.Context) bool {
	username, password, ok := e.Request().BasicAuth()
	if !ok || s.config.AdminPassword == "" {
		return false
	}
	got, want := sha256.Sum256([]byte(password)), sha256.Sum256([]byte(s.config.AdminPassword))
	passwordOK := subtle.ConstantTimeCompare(got[:], want[:]) == 1
	return passwordOK && username == "admin"
}

// repoReaderKey is the echo context key of the request's repoReader.
const repoReaderKey = "repoReader"

// repoReader is who a read is for, if it says.
type repoReader struct {
	admin     bool
	moderator bool   // the admin, where only taken-down accounts are open to them
	did       string // the account signed in, if any
}

// handleRepoReadMiddleware is the optional authentication of the reads that
// anyone may make. It only finds out who asks; repoForRead decides what they
// may read. As in the reference (authorizationOrAdminTokenOptional), it is for
// the sync methods, and credentials that are sent have to be good even where
// none are needed. The repo methods ignore any there. Here the admin's open an
// account that is taken down, so that its records can be reviewed.
func (s *Server) handleRepoReadMiddleware(next echo.HandlerFunc) echo.HandlerFunc {
	session := s.handleLegacySessionMiddleware(s.handleOauthSessionMiddleware(func(e echo.Context) error {
		// Only an account's own session, not a token it signed for a service.
		if kind := e.Get("credentialKind"); kind == credentialLegacyAccess || kind == credentialOAuth {
			did, _ := e.Get("did").(string)
			e.Set(repoReaderKey, repoReader{did: did})
		}
		return next(e)
	}))
	return func(e echo.Context) error {
		if !strings.HasPrefix(e.Request().URL.Path, "/xrpc/com.atproto.sync.") {
			if s.isAdminBasicAuth(e) {
				setAuthHeaders(e)
				e.Set(repoReaderKey, repoReader{moderator: true})
			}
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
			if !s.isAdminBasicAuth(e) {
				return xrpc.Fail(e, http.StatusUnauthorized, "", "")
			}
			e.Set(repoReaderKey, repoReader{admin: true})
			return next(e)
		case schemeBearer, schemeDPoP:
			return session(e)
		}
		return xrpc.InvalidToken(e, "Unsupported authorization type: "+scheme)
	}
}

// readerIsOperator reports whether a request is the admin's. The operator may
// look at a single record or blob that is taken down, in getRecord and getBlob,
// to review it. The reference shows those to nobody.
func readerIsOperator(e echo.Context) bool {
	reader, _ := e.Get(repoReaderKey).(repoReader)
	return reader.admin || reader.moderator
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
	var r servedRepo
	if err := s.db.Raw(ctx, `SELECT r.did, a.handle, r.rev, r.root, r.since_floor, r.deactivated, r.takedown_ref
		FROM repos r LEFT JOIN actors a ON a.did = r.did WHERE r.did = ?`, nil, did).Scan(&r).Error; err != nil {
		return nil, err
	}
	if r.Did == "" {
		return nil, gorm.ErrRecordNotFound
	}
	return &r, nil
}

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
func (s *Server) repoForRead(e echo.Context, ident string) (*servedRepo, error) {
	repo, err := s.hostedRepo(e.Request().Context(), ident)
	if err != nil {
		return nil, err
	}
	if reader, ok := e.Get(repoReaderKey).(repoReader); ok {
		if reader.admin || reader.did == repo.Did || (reader.moderator && repo.TakedownRef != nil) {
			return repo, nil
		}
	}
	switch {
	case repo.TakedownRef != nil:
		return nil, xrpc.NewError(http.StatusBadRequest, "RepoTakendown", "Repo has been takendown: "+ident)
	case repo.Deactivated:
		return nil, xrpc.NewError(http.StatusBadRequest, "RepoDeactivated", "Repo has been deactivated: "+ident)
	}
	return repo, nil
}

// isRepoUnavailable reports whether err is repoForRead's refusal, rather than
// a failure to find out.
func isRepoUnavailable(err error) bool {
	var xe *xrpc.Error
	return errors.As(err, &xe) && xe.Status == http.StatusBadRequest
}
