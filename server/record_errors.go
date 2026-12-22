package server

import (
	"errors"
	"log/slog"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
)

// recordWriteError answers a failed createRecord, putRecord, deleteRecord or
// applyWrites: each refusal as its own client error, the rest as a 500.
func recordWriteError(e echo.Context, logger *slog.Logger, err error) error {
	var blobErr blobRefError
	var scopeErr repoScopeError
	var downErr errAccountTakenDown
	var inputErr lexdata.InputError
	var repoErr *writeRepoError
	switch {
	case errors.As(err, &blobErr):
		return e.JSON(400, map[string]string{"error": blobErr.name, "message": blobErr.msg})
	case errors.As(err, &scopeErr):
		return helpers.InsufficientScopeError(e, scopeErr.Error())
	case errors.As(err, &downErr):
		return e.JSON(401, map[string]string{"error": "AccountTakedown", "message": "Account has been taken down"})
	case errors.Is(err, errRepoUnsettled):
		return xrpc.Write(e, err)
	case errors.Is(err, errRepoGone):
		return repoGoneError(e)
	case errors.As(err, &repoErr):
		return e.JSON(repoErr.status, map[string]string{"error": repoErr.name, "message": repoErr.msg})
	case errors.As(err, &inputErr):
		return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": inputErr.Error()})
	case errors.Is(err, errInvalidCollection):
		if msg := writeErrorMessage(err); msg != nil {
			return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": *msg})
		}
		return helpers.InputError(e, nil)
	case errors.Is(err, errInvalidWrite):
		return e.JSON(400, map[string]string{"error": "InvalidRequest", "message": err.Error()})
	case errors.Is(err, errInvalidSwap):
		return e.JSON(400, map[string]string{"error": "InvalidSwap", "message": err.Error()})
	}
	logger.Error("error applying writes", "error", err)
	return helpers.ServerError(e, nil)
}
