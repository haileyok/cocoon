package server

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos"
	"github.com/labstack/echo/v4"
)

type ServerReserveKemKeyRequest struct {
	Did *string `json:"did"`
}

type ServerReserveKemKeyResponse struct {
	KemKey string `json:"kemKey"`
}

// maxReservedKemKeys caps KEM key reservations, as maxReservedSigningKeys
// does signing key reservations; they expire after reservationTTL alike.
const maxReservedKemKeys = 10_000

// handleServerReserveKemKey reserves an #atproto_kem key for an account
// migrating in, so the account can name it in its DID document before it
// moves. Reserving again for the same DID returns the same key.
func (s *Server) handleServerReserveKemKey(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleServerReserveKemKey")

	var req ServerReserveKemKeyRequest
	if err := e.Bind(&req); err != nil {
		return helpers.InputError(e, nil)
	}
	if req.Did != nil && *req.Did == "" {
		req.Did = nil
	}
	if req.Did != nil {
		if _, err := atmos.ParseDID(*req.Did); err != nil {
			return helpers.InputError(e, nil)
		}
	}
	if !s.allowKeyReservation(e, "kem") {
		return rateLimitExceeded(e)
	}

	unlock := s.lockRepoWrite("reserved-kem-keys")
	defer unlock()
	var keyDid string
	err := s.db.Transaction(ctx, func(tx *db.DB) error {
		if err := lockReservations(ctx, tx, "reserved_kem_keys"); err != nil {
			return err
		}
		if err := expireReservations(ctx, tx, "reserved_kem_keys"); err != nil {
			return err
		}
		if req.Did != nil {
			var existing []models.ReservedKemKey
			if err := tx.Client().Where("did = ?", *req.Did).Order("created_at, key_did").Limit(1).Find(&existing).Error; err != nil {
				return err
			}
			if len(existing) != 0 {
				keyDid = existing[0].KeyDid
				return nil
			}
		}
		if err := makeReservationRoom(ctx, tx, "reserved_kem_keys", maxReservedKemKeys); err != nil {
			return err
		}
		k, newKeyDid, err := newKemKey()
		if err != nil {
			return err
		}
		keyDid = newKeyDid
		return tx.Create(ctx, &models.ReservedKemKey{
			KeyDid:     keyDid,
			Did:        req.Did,
			PrivateKey: k.Bytes(),
			CreatedAt:  time.Now().UTC(),
		}, nil).Error
	})
	if errors.Is(err, errReservationCapacity) {
		return e.JSON(http.StatusServiceUnavailable, map[string]string{"error": "ReservationCapacityExceeded", "message": "New reservations are unavailable; existing reservations remain usable."})
	}
	if err != nil {
		logger.Error("error reserving kem key", "error", err)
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
