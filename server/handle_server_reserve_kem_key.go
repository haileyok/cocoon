package server

import (
	"context"
	"time"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

type ServerReserveKemKeyRequest struct {
	Did *string `json:"did"`
}

type ServerReserveKemKeyResponse struct {
	KemKey string `json:"kemKey"`
}

// handleServerReserveKemKey reserves an #atproto_kem key for an account
// migrating in, so the account can name it in its DID document before it
// moves. Reserving again for the same DID returns the same key.
func (s *Server) handleServerReserveKemKey(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleServerReserveKemKey")

	var req ServerReserveKemKeyRequest
	if err := e.Bind(&req); err != nil {
		logger.Error("could not bind reserve kem key request", "error", err)
		return helpers.ServerError(e, nil)
	}
	if req.Did != nil && *req.Did == "" {
		req.Did = nil
	}

	if req.Did != nil {
		existing, err := s.getReservedKemKey(ctx, *req.Did)
		if err != nil {
			logger.Error("error looking up reserved kem key", "error", err)
			return helpers.ServerError(e, nil)
		}
		if existing != nil {
			return e.JSON(200, ServerReserveKemKeyResponse{KemKey: existing.KeyDid})
		}
	}

	k, keyDid, err := newKemKey()
	if err != nil {
		logger.Error("error creating kem key", "error", err)
		return helpers.ServerError(e, nil)
	}
	reserved := models.ReservedKemKey{
		KeyDid:     keyDid,
		Did:        req.Did,
		PrivateKey: k.Bytes(),
		CreatedAt:  time.Now(),
	}
	if err := s.db.Create(ctx, &reserved, nil).Error; err != nil {
		logger.Error("error storing reserved kem key", "error", err)
		return helpers.ServerError(e, nil)
	}

	return e.JSON(200, ServerReserveKemKeyResponse{KemKey: keyDid})
}

// getReservedKemKey finds a reservation by the account's DID, or by the
// key's own did:key.
func (s *Server) getReservedKemKey(ctx context.Context, keyDidOrDid string) (*models.ReservedKemKey, error) {
	var rows []models.ReservedKemKey
	if err := s.db.Client().WithContext(ctx).
		Where("did = ? OR key_did = ?", keyDidOrDid, keyDidOrDid).
		Limit(1).Find(&rows).Error; err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return nil, nil
	}
	return &rows[0], nil
}

func (s *Server) deleteReservedKemKey(ctx context.Context, reserved *models.ReservedKemKey) error {
	return s.db.Client().WithContext(ctx).Where("key_did = ?", reserved.KeyDid).Delete(&models.ReservedKemKey{}).Error
}
