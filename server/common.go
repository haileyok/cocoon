package server

import (
	"context"
	"errors"
	"strings"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/models"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jcalabro/atmos"
	"github.com/labstack/echo/v4"
	"github.com/mattn/go-sqlite3"
	"gorm.io/gorm"
)

func (s *Server) getActorByHandle(ctx context.Context, handle string) (*models.Actor, error) {
	// First drops a zero-valued condition, so an empty handle would match
	// whichever actor comes first.
	if handle == "" {
		return nil, gorm.ErrRecordNotFound
	}
	var actor models.Actor
	if err := s.db.First(ctx, &actor, models.Actor{Handle: handle}).Error; err != nil {
		return nil, err
	}
	if actor.Did == "" {
		return nil, gorm.ErrRecordNotFound
	}
	return &actor, nil
}

// getAvailableActorByHandle is getActorByHandle limited to accounts that are
// neither deactivated nor taken down, as the reference PDS's getAccount is by
// default. Handle resolution uses it so a hidden account's handle does not
// resolve to its DID.
func (s *Server) getAvailableActorByHandle(ctx context.Context, handle string) (*models.Actor, error) {
	actor, err := s.getActorByHandle(ctx, handle)
	if err != nil {
		return nil, err
	}
	var repo models.Repo
	if err := s.db.First(ctx, &repo, models.Repo{Did: actor.Did}).Error; err != nil {
		return nil, err
	}
	if !repo.Active() {
		return nil, gorm.ErrRecordNotFound
	}
	return actor, nil
}

// errInvalidRepoIdent is resolveRepoIdent's error for a `repo` parameter
// that is neither a DID nor a syntactically valid handle.
var errInvalidRepoIdent = errors.New("repo is not a valid at-identifier")

// resolveRepoIdent maps a `repo` parameter (an at-identifier: a DID or a
// handle) to the DID it names here. A DID is returned unchanged, whether or
// not this PDS hosts it; a handle is matched case-insensitively, as the
// reference PDS's getAccount does, and is gorm.ErrRecordNotFound if no local
// account holds it (or it is empty). A handle that isn't valid handle syntax
// is errInvalidRepoIdent: it is checked before lowercasing, because Unicode
// lowercasing folds some non-ASCII letters (the Kelvin sign, U+212A, to
// "k") onto ASCII and would match another account's handle.
func (s *Server) resolveRepoIdent(ctx context.Context, ident string) (string, error) {
	if strings.HasPrefix(ident, "did:") {
		return ident, nil
	}
	if ident != "" {
		if _, err := atmos.ParseHandle(ident); err != nil {
			return "", errInvalidRepoIdent
		}
	}
	actor, err := s.getActorByHandle(ctx, strings.ToLower(ident))
	if err != nil {
		return "", err
	}
	return actor.Did, nil
}

// resolvedRepoKey is the echo context key under which the read middleware
// records how it resolved the request's repo parameter.
const resolvedRepoKey = "resolvedRepo"

type resolvedRepo struct {
	ident, did string
	err        error
}

// repoParamDid resolves a handler's repo parameter. Behind the read
// middleware it reuses the middleware's resolution of that same parameter,
// so the handler serves exactly the account the middleware checked (a
// handle moved to another account between two lookups can't slip past the
// inactive-repo check) and the handle isn't looked up twice.
func (s *Server) repoParamDid(e echo.Context, ident string) (string, error) {
	if r, ok := e.Get(resolvedRepoKey).(resolvedRepo); ok && r.ident == ident {
		return r.did, r.err
	}
	return s.resolveRepoIdent(e.Request().Context(), ident)
}

// accountExists reports whether the DID has a repo or an actor row here.
func (s *Server) accountExists(ctx context.Context, did string) (bool, error) {
	var n int64
	if err := s.db.Raw(ctx, "SELECT (SELECT COUNT(*) FROM repos WHERE did = ?) + (SELECT COUNT(*) FROM actors WHERE did = ?)", nil, did, did).Scan(&n).Error; err != nil {
		return false, err
	}
	return n > 0, nil
}

// normalizeEmail is the form an email is stored and looked up in. Emails are
// case-insensitive, as in the reference PDS, which lowercases them likewise.
func normalizeEmail(email string) string { return strings.ToLower(email) }

func (s *Server) getRepoByEmail(ctx context.Context, email string) (*models.Repo, error) {
	var repo models.Repo
	if err := s.db.First(ctx, &repo, models.Repo{Email: normalizeEmail(email)}).Error; err != nil {
		return nil, err
	}
	if repo.Did == "" {
		return nil, gorm.ErrRecordNotFound
	}
	return &repo, nil
}

func (s *Server) getRepoActorByEmail(ctx context.Context, email string) (*models.RepoActor, error) {
	var repo models.RepoActor
	if err := s.db.Raw(ctx, "SELECT r.*, a.* FROM repos r LEFT JOIN actors a ON r.did = a.did WHERE r.email = ?", nil, normalizeEmail(email)).Scan(&repo).Error; err != nil {
		return nil, err
	}
	if repo.Repo.Did == "" {
		return nil, gorm.ErrRecordNotFound
	}
	return &repo, nil
}

// consumeInviteCode atomically claims one use of an invite code. It returns
// false when the code does not exist or has no remaining uses. The conditional
// update guarantees a single-use code can be consumed at most once, even under
// concurrent createAccount requests, and never drives the count below zero.
func consumeInviteCode(ctx context.Context, tx *db.DB, code string) (bool, error) {
	res := tx.Exec(ctx, "UPDATE invite_codes SET remaining_use_count = remaining_use_count - 1 WHERE code = ? AND remaining_use_count > 0", nil, code)
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected > 0, nil
}

func (s *Server) getRepoActorByDid(ctx context.Context, did string) (*models.RepoActor, error) {
	var repo models.RepoActor
	if err := s.db.Raw(ctx, "SELECT r.*, a.* FROM repos r LEFT JOIN actors a ON r.did = a.did WHERE r.did = ?", nil, did).Scan(&repo).Error; err != nil {
		return nil, err
	}
	if repo.Repo.Did == "" {
		return nil, gorm.ErrRecordNotFound
	}
	return &repo, nil
}

// bindQuery binds only the URL query parameters. echo's Bind also decodes a
// request body, which on GET handlers would let a body override the very
// parameters a middleware vetted.
func bindQuery(e echo.Context, i any) error {
	return (&echo.DefaultBinder{}).BindQueryParams(e, i)
}

// isUniqueViolation reports whether err is a unique constraint violation
// from either supported database.
func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	var sqliteErr sqlite3.Error
	if errors.As(err, &sqliteErr) {
		return sqliteErr.ExtendedCode == sqlite3.ErrConstraintUnique
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "23505"
	}
	return false
}
