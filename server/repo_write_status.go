package server

import (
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
		return true, e.JSON(401, map[string]string{"error": "AccountDeactivated", "message": "Account is deactivated"})
	}
	return false, nil
}
