package server

import (
	"context"
	"crypto/subtle"
	"time"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/models"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/gt"
	"github.com/labstack/echo/v4"
	"golang.org/x/crypto/bcrypt"
)

type ComAtprotoServerDeleteAccountRequest struct {
	Did      string `json:"did" validate:"required"`
	Password string `json:"password" validate:"required"`
	Token    string `json:"token" validate:"required"`
}

func (s *Server) handleServerDeleteAccount(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleServerDeleteAccount")

	// Unauthenticated and password-checking, so limited per client IP as in
	// the reference PDS.
	if !s.allowDeleteAccount(e) {
		return rateLimitExceeded(e)
	}

	var req ComAtprotoServerDeleteAccountRequest
	if err := e.Bind(&req); err != nil {
		logger.Error("error binding", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := e.Validate(&req); err != nil {
		logger.Error("error validating", "error", err)
		return helpers.ServerError(e, nil)
	}

	// No account has a longer DID, so don't count one against the limits
	// (or look it up).
	if len(req.Did) > maxLoginIdentifierBytes {
		return echo.NewHTTPError(400, "account not found")
	}

	// This checks the account's password, so it shares createSession's
	// per-identifier limit: guessing here must not get around it.
	if !s.loginLimits.allow(e, req.Did, s.limitNow()) {
		return rateLimitExceeded(e)
	}

	// Verify the password and token before taking the repository lock, so a
	// guess (and its bcrypt) never holds up the account's own writes.
	urepo, err := s.getRepoActorByDid(ctx, req.Did)
	if err != nil {
		logger.Error("error getting repo", "error", err)
		return echo.NewHTTPError(400, "account not found")
	}

	if err := bcrypt.CompareHashAndPassword([]byte(urepo.Repo.Password), []byte(req.Password)); err != nil {
		logger.Error("password mismatch", "error", err)
		return echo.NewHTTPError(401, "Invalid did or password")
	}

	if err := checkAccountDeleteToken(&urepo.Repo, req.Token); err != nil {
		logger.Error("invalid deletion token", "error", err)
		return err
	}

	// Deletion must serialize with lazy index backfill and blob publication,
	// not just ordinary repository writes. Keep the lock through COMMIT.
	unlock := s.lockRepoWrite(req.Did)
	defer unlock()

	// The password or token may have changed while unlocked; re-check them
	// against the row as it is now, without a second bcrypt.
	latest, err := s.getRepoActorByDid(ctx, req.Did)
	if err != nil {
		logger.Error("error getting repo", "error", err)
		return echo.NewHTTPError(400, "account not found")
	}
	if latest.Repo.Password != urepo.Repo.Password {
		logger.Error("password changed during deletion")
		return echo.NewHTTPError(401, "Invalid did or password")
	}
	if err := checkAccountDeleteToken(&latest.Repo, req.Token); err != nil {
		logger.Error("invalid deletion token", "error", err)
		return err
	}
	// As in the reference PDS, a taken-down account can't be deleted by its
	// owner. Takedowns take the repository lock, so this check is current.
	if latest.Repo.TakenDown() {
		return errAccountTakedown()
	}

	tx := s.db.Begin(ctx)
	if tx.Error != nil {
		logger.Error("error starting transaction", "error", tx.Error)
		return helpers.ServerError(e, nil)
	}

	status := "error"
	defer func() {
		if status == "error" {
			if err := tx.Rollback().Error; err != nil {
				logger.Error("error rolling back after delete failure", "error", err)
			}
		}
	}()

	if err := tx.Exec("DELETE FROM blocks WHERE did = ?", req.Did).Error; err != nil {
		logger.Error("error deleting blocks", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := tx.Exec("DELETE FROM records WHERE did = ?", req.Did).Error; err != nil {
		logger.Error("error deleting records", "error", err)
		return helpers.ServerError(e, nil)
	}

	for _, model := range []any{&models.PublicBlobRef{}, &models.PublicBlobIndex{}} {
		if err := tx.Where("did = ?", req.Did).Delete(model).Error; err != nil {
			logger.Error("error deleting public blob index", "error", err)
			return helpers.ServerError(e, nil)
		}
	}

	var s3Deletes []cidutil.Key
	if s.s3Config != nil && s.s3Config.BlobstoreEnabled {
		var stored [][]byte
		if err := tx.Raw("SELECT DISTINCT cid FROM blobs WHERE did = ? AND storage = 's3'", req.Did).Scan(&stored).Error; err != nil {
			logger.Error("error listing account blobs", "error", err)
			return helpers.ServerError(e, nil)
		}
		for _, raw := range stored {
			c, err := cidutil.CastKey(raw)
			if err != nil {
				logger.Warn("skipping invalid S3 blob CID", "error", err)
				continue
			}
			s3Deletes = append(s3Deletes, c)
		}
	}
	// Accounts can still have database-backed files after switching to S3.
	if err := tx.Exec("DELETE FROM blob_parts WHERE blob_id IN (SELECT id FROM blobs WHERE did = ?)", req.Did).Error; err != nil {
		logger.Error("error deleting blob parts", "error", err)
		return helpers.ServerError(e, nil)
	}
	if err := tx.Exec("DELETE FROM blobs WHERE did = ?", req.Did).Error; err != nil {
		logger.Error("error deleting blobs", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := tx.Exec("DELETE FROM tokens WHERE did = ?", req.Did).Error; err != nil {
		logger.Error("error deleting tokens", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := tx.Exec("DELETE FROM refresh_tokens WHERE did = ?", req.Did).Error; err != nil {
		logger.Error("error deleting refresh tokens", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := tx.Exec("DELETE FROM reserved_keys WHERE did = ?", req.Did).Error; err != nil {
		logger.Error("error deleting reserved keys", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := tx.Exec("DELETE FROM invite_codes WHERE did = ?", req.Did).Error; err != nil {
		logger.Error("error deleting invite codes", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := tx.Exec("DELETE FROM two_factor_credentials WHERE did = ?", req.Did).Error; err != nil {
		logger.Error("error deleting two factor credentials", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := tx.Exec("DELETE FROM two_factor_backup_codes WHERE did = ?", req.Did).Error; err != nil {
		logger.Error("error deleting two factor backup codes", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := s.deleteAccountState(tx, req.Did); err != nil {
		logger.Error("error deleting account state", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := tx.Exec("DELETE FROM actors WHERE did = ?", req.Did).Error; err != nil {
		logger.Error("error deleting actor", "error", err)
		return helpers.ServerError(e, nil)
	}

	// Takedowns take the repository lock, so the check above holds; the
	// takedown condition here is defence in depth. Password resets and new
	// deletion codes do not take the lock, so the DELETE also matches only
	// the password hash and code checked above. If any of these changed, the
	// deletion rolls back and the caller is told which.
	res := tx.Exec("DELETE FROM repos WHERE did = ? AND takedown_ref IS NULL AND password = ? AND account_delete_code = ?",
		req.Did, latest.Repo.Password, *latest.Repo.AccountDeleteCode)
	if res.Error != nil {
		logger.Error("error deleting repo", "error", res.Error)
		return helpers.ServerError(e, nil)
	}
	if res.RowsAffected != 1 {
		var now models.Repo
		if err := tx.Raw("SELECT * FROM repos WHERE did = ?", req.Did).Scan(&now).Error; err != nil {
			logger.Error("error re-reading repo after failed delete", "error", err)
			return helpers.ServerError(e, nil)
		}
		switch {
		case now.Did == "":
			logger.Error("account removed during deletion")
			return echo.NewHTTPError(400, "account not found")
		case now.TakenDown():
			logger.Error("account taken down during deletion")
			return errAccountTakedown()
		case now.Password != latest.Repo.Password:
			logger.Error("password changed during deletion")
			return echo.NewHTTPError(401, "Invalid did or password")
		default:
			logger.Error("deletion token changed during deletion")
			return checkAccountDeleteTokenOrInvalid(&now, req.Token)
		}
	}

	status = "ok"

	if err := tx.Commit().Error; err != nil {
		logger.Error("error committing transaction", "error", err)
		return helpers.ServerError(e, nil)
	}

	s.sequenceAccountDeletion(context.WithoutCancel(ctx), req.Did, &firehose.Event{
		RepoAccount: &comatproto.SyncSubscribeRepos_Account{
			Active: false,
			DID:    req.Did,
			Status: gt.Some("deleted"),
			Seq:    time.Now().UnixMicro(),
			Time:   httpclient.FormatISO8601(time.Now()),
		},
	})

	if len(s3Deletes) > 0 {
		// The account is gone. Give each batch its own deadline even if
		// the client disconnects or an earlier batch times out.
		s.deleteS3Blobs(context.WithoutCancel(ctx), req.Did, s3Deletes)
	}
	return e.NoContent(200)
}

// checkAccountDeleteToken reports the reference PDS's error if token is not
// the account's current, unexpired deletion code.
func checkAccountDeleteToken(repo *models.Repo, token string) error {
	if repo.AccountDeleteCode == nil || repo.AccountDeleteCodeExpiresAt == nil ||
		subtle.ConstantTimeCompare([]byte(*repo.AccountDeleteCode), []byte(token)) != 1 {
		return echo.NewHTTPError(400, map[string]interface{}{
			"error":   "InvalidToken",
			"message": "Token is invalid",
		})
	}
	if time.Now().UTC().After(*repo.AccountDeleteCodeExpiresAt) {
		return echo.NewHTTPError(400, map[string]interface{}{
			"error":   "ExpiredToken",
			"message": "Token is expired",
		})
	}
	return nil
}

// errAccountTakedown is the reference PDS's refusal to delete a taken-down
// account (AuthRequiredError, AccountTakedown).
func errAccountTakedown() error {
	return echo.NewHTTPError(401, map[string]interface{}{
		"error":   "AccountTakedown",
		"message": "Account has been taken down",
	})
}

// checkAccountDeleteTokenOrInvalid is checkAccountDeleteToken for a token
// already known not to be the one checked: it always reports an error.
func checkAccountDeleteTokenOrInvalid(repo *models.Repo, token string) error {
	if err := checkAccountDeleteToken(repo, token); err != nil {
		return err
	}
	return echo.NewHTTPError(400, map[string]interface{}{
		"error":   "InvalidToken",
		"message": "Token is invalid",
	})
}
