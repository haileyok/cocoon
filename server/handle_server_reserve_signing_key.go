package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

const maxReservedSigningKeys = 10_000

// createAccount consumes reservations only by DID, so one made without a DID
// is never used. Such reservations expire, and give way at capacity, rather
// than letting anonymous requests hold the pool and block migrations.
const anonymousReservationTTL = 24 * time.Hour

const anonymousReservation = "(did IS NULL OR did = '')"

var errReservationCapacity = errors.New("signing key reservation capacity reached")

type ServerReserveSigningKeyRequest struct {
	Did *string `json:"did"`
}

type ServerReserveSigningKeyResponse struct {
	SigningKey string `json:"signingKey"`
}

func (s *Server) handleServerReserveSigningKey(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleServerReserveSigningKey")

	mediaType, _, err := mime.ParseMediaType(e.Request().Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return e.JSON(http.StatusUnsupportedMediaType, map[string]string{"error": "InvalidRequest"})
	}
	const maxBodyBytes = 150 * 1024
	if e.Request().ContentLength > maxBodyBytes {
		if e.Request().ProtoMajor == 1 {
			e.Response().Header().Set("Connection", "close")
		}
		return e.JSON(http.StatusRequestEntityTooLarge, map[string]string{"error": "InvalidRequest"})
	}
	// Let net/http close the body; closing here can stall on an unfinished body.
	body := http.MaxBytesReader(e.Response(), e.Request().Body, maxBodyBytes)
	data, err := io.ReadAll(body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			// Echo's response wrapper hides net/http's requestTooLarge hook.
			if e.Request().ProtoMajor == 1 {
				e.Response().Header().Set("Connection", "close")
			}
			return e.JSON(http.StatusRequestEntityTooLarge, map[string]string{"error": "InvalidRequest"})
		}
		return helpers.InputError(e, nil)
	}
	var req *ServerReserveSigningKeyRequest
	if err := json.Unmarshal(data, &req); err != nil || req == nil {
		return helpers.InputError(e, nil)
	}
	if req.Did != nil {
		if _, err := syntax.ParseDID(*req.Did); err != nil {
			return helpers.InputError(e, nil)
		}
	}

	unlock := s.lockRepoWrite("reserved-keys")
	defer unlock()
	var keyDid string
	err = s.db.Transaction(ctx, func(tx *db.DB) error {
		// Serialize before reading: PostgreSQL needs a table lock even when
		// there are no reservations; SQLite needs writer intent before reads.
		lock := "UPDATE reserved_keys SET key_did = key_did WHERE 1 = 0"
		if tx.Client().Dialector.Name() == "postgres" {
			lock = "LOCK TABLE reserved_keys IN EXCLUSIVE MODE"
		}
		if err := tx.Exec(ctx, lock, nil).Error; err != nil {
			return err
		}
		if req.Did != nil {
			var existing models.ReservedKey
			result := tx.Client().Where("did = ?", *req.Did).Order("created_at, key_did").Limit(1).Find(&existing)
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected != 0 {
				keyDid = existing.KeyDid
				return nil
			}
		}
		if err := tx.Exec(ctx, "DELETE FROM reserved_keys WHERE "+anonymousReservation+" AND created_at < ?", nil, time.Now().UTC().Add(-anonymousReservationTTL)).Error; err != nil {
			return err
		}
		var count int64
		if err := tx.Client().Model(&models.ReservedKey{}).Count(&count).Error; err != nil {
			return err
		}
		if count >= maxReservedSigningKeys {
			need := count - maxReservedSigningKeys + 1
			result := tx.Exec(ctx, "DELETE FROM reserved_keys WHERE key_did IN (SELECT key_did FROM reserved_keys WHERE "+anonymousReservation+" ORDER BY created_at, key_did LIMIT ?)", nil, need)
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected < need {
				return errReservationCapacity
			}
		}
		k, err := atcrypto.GeneratePrivateKeyK256()
		if err != nil {
			return err
		}
		pubKey, err := k.PublicKey()
		if err != nil {
			return err
		}
		keyDid = pubKey.DIDKey()
		return tx.Create(ctx, &models.ReservedKey{KeyDid: keyDid, Did: req.Did, PrivateKey: k.Bytes(), CreatedAt: time.Now().UTC()}, nil).Error
	})
	if errors.Is(err, errReservationCapacity) {
		return e.JSON(http.StatusServiceUnavailable, map[string]string{"error": "ReservationCapacityExceeded", "message": "New reservations are unavailable; existing reservations remain usable."})
	}
	if err != nil {
		logger.Error("error reserving signing key", "error", err)
		return helpers.ServerError(e, nil)
	}
	return e.JSON(200, ServerReserveSigningKeyResponse{
		SigningKey: keyDid,
	})
}

func (s *Server) getReservedKey(ctx context.Context, keyDidOrDid string) (*models.ReservedKey, error) {
	var reservedKey models.ReservedKey

	err := s.db.Client().WithContext(ctx).Where("key_did = ?", keyDidOrDid).Take(&reservedKey).Error
	if err == nil {
		return &reservedKey, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, err
	}
	err = s.db.Client().WithContext(ctx).Where("did = ?", keyDidOrDid).Order("created_at, key_did").Take(&reservedKey).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &reservedKey, nil
}
