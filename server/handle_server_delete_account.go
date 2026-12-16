package server

import (
	"context"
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

	var req ComAtprotoServerDeleteAccountRequest
	if err := e.Bind(&req); err != nil {
		logger.Error("error binding", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := e.Validate(&req); err != nil {
		logger.Error("error validating", "error", err)
		return helpers.ServerError(e, nil)
	}

	// This endpoint is unauthenticated. Do not retain a repository mutex for
	// arbitrary nonexistent DIDs; the lookup under the lock is authoritative.
	if _, err := s.getRepoActorByDid(ctx, req.Did); err != nil {
		logger.Error("error getting repo", "error", err)
		return echo.NewHTTPError(400, "account not found")
	}

	// Deletion must serialize with lazy index backfill and blob publication,
	// not just ordinary repository writes. Keep the lock through COMMIT.
	unlock := s.lockRepoWrite(req.Did)
	defer unlock()

	urepo, err := s.getRepoActorByDid(ctx, req.Did)
	if err != nil {
		logger.Error("error getting repo", "error", err)
		return echo.NewHTTPError(400, "account not found")
	}

	if err := bcrypt.CompareHashAndPassword([]byte(urepo.Repo.Password), []byte(req.Password)); err != nil {
		logger.Error("password mismatch", "error", err)
		return echo.NewHTTPError(401, "Invalid did or password")
	}

	if urepo.Repo.AccountDeleteCode == nil || urepo.Repo.AccountDeleteCodeExpiresAt == nil {
		logger.Error("no deletion token found for account")
		return echo.NewHTTPError(400, map[string]interface{}{
			"error":   "InvalidToken",
			"message": "Token is invalid",
		})
	}

	if *urepo.Repo.AccountDeleteCode != req.Token {
		logger.Error("deletion token mismatch")
		return echo.NewHTTPError(400, map[string]interface{}{
			"error":   "InvalidToken",
			"message": "Token is invalid",
		})
	}

	if time.Now().UTC().After(*urepo.Repo.AccountDeleteCodeExpiresAt) {
		logger.Error("deletion token expired")
		return echo.NewHTTPError(400, map[string]interface{}{
			"error":   "ExpiredToken",
			"message": "Token is expired",
		})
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

	if err := tx.Exec("DELETE FROM repos WHERE did = ?", req.Did).Error; err != nil {
		logger.Error("error deleting repo", "error", err)
		return helpers.ServerError(e, nil)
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
			Time:   time.Now().Format(httpclient.ISO8601),
		},
	})

	if len(s3Deletes) > 0 {
		// The account is gone. Give each batch its own deadline even if
		// the client disconnects or an earlier batch times out.
		s.deleteS3Blobs(context.WithoutCancel(ctx), req.Did, s3Deletes)
	}
	return e.NoContent(200)
}
