package server

import (
	"context"
	"errors"
	"strings"

	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/models"
	"gorm.io/gorm"
)

// writeRepoError refuses a write because of the account its repo parameter
// names. The status, name and message are the reference PDS's.
type writeRepoError struct {
	status    int
	name, msg string
}

func (e *writeRepoError) Error() string { return e.msg }

var (
	errAccountNotFound    = &writeRepoError{403, "AccountNotFound", "Account not found"}
	errAccountDeactivated = &writeRepoError{401, "AccountDeactivated", "Account is deactivated"}
	errOtherAccount       = &writeRepoError{401, "AuthenticationRequired", "Authentication Required"}
)

// checkWriteRepo checks that a write's repo parameter, a DID or a handle,
// names the caller's own account. Unlike the reference it lets a deactivated
// account write to its own repo, which account migration relies on.
func (s *Server) checkWriteRepo(ctx context.Context, ident string, caller *models.RepoActor) error {
	if ident == caller.Repo.Did || caller.Handle != "" && strings.EqualFold(ident, caller.Handle) && isASCII(ident) {
		return nil
	}
	did, err := s.resolveRepoIdent(ctx, ident)
	if errors.Is(err, errInvalidRepoIdent) {
		return lexdata.InputError("Invalid AT identifier (got " + lexdata.QuoteJS(ident) + ") at $.repo")
	}
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	var other *models.RepoActor
	if err == nil {
		other, err = s.getRepoActorByDid(ctx, did)
	}
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		return errAccountNotFound
	case err != nil:
		return err
	case did == caller.Repo.Did:
		return nil
	case other.Repo.TakenDown():
		return errAccountTakenDown{}
	case !other.Repo.Active():
		return errAccountDeactivated
	}
	return errOtherAccount
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}
