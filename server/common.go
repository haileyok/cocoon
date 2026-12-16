package server

import (
	"context"
	"errors"
	"strings"

	"github.com/haileyok/cocoon/models"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/labstack/echo/v4"
	"github.com/mattn/go-sqlite3"
	"gorm.io/gorm"
)

func (s *Server) getActorByHandle(ctx context.Context, handle string) (*models.Actor, error) {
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
func (s *Server) consumeInviteCode(ctx context.Context, code string) (bool, error) {
	res := s.db.Exec(ctx, "UPDATE invite_codes SET remaining_use_count = remaining_use_count - 1 WHERE code = ? AND remaining_use_count > 0", nil, code)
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
