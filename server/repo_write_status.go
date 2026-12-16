package server

import (
	"errors"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

// refuseInactiveRepoWrite refuses a record write from an account that is taken
// down or deactivated, as the reference PDS's write handlers do with
// findAccount({checkTakedown, checkDeactivated}), whatever the credential
// (session, app password or OAuth). A takedown outranks deactivation. It
// reports whether it refused, with the response's error.
//
// RepoMan.applyWrites itself still commits to a deactivated repo (without a
// firehose event) for cocoon's internal writers; this gate is for clients.
func refuseInactiveRepoWrite(e echo.Context, repo *models.Repo) (bool, error) {
	switch {
	case repo.TakenDown():
		return true, helpers.InputError(e, to.StringPtr("AccountTakedown"))
	case repo.Deactivated:
		return true, accountDeactivatedError(e)
	}
	return false, nil
}

func accountDeactivatedError(e echo.Context) error {
	return e.JSON(401, map[string]string{"error": "AccountDeactivated", "message": "Account is deactivated"})
}

// errAccountDeactivated marks a client write refused under the write lock
// because the account was deactivated after its request was authenticated.
var errAccountDeactivated = errors.New("account deactivated")

// clientRepoWriteAuthorization is repoWriteAuthorization for a client's
// write. Its first call, which RepoMan.applyWrites makes under the account's
// write lock, also re-reads the account and refuses the write with
// errAccountDeactivated if it was deactivated since refuseInactiveRepoWrite
// checked it. (A takedown is re-checked by RepoMan.applyWrites itself.)
func (s *Server) clientRepoWriteAuthorization(e echo.Context, did string) func(collection, action string) error {
	scope := s.repoWriteAuthorization(e)
	checked := false
	return func(collection, action string) error {
		if !checked {
			current, err := s.getRepoActorByDid(e.Request().Context(), did)
			if err != nil {
				return err
			}
			if current.Repo.Deactivated && !current.Repo.TakenDown() {
				return errAccountDeactivated
			}
			checked = true
		}
		return scope(collection, action)
	}
}
