package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

const maxReservedSigningKeys = 10_000

// Reservations take no session, so none may hold the pool for good. One that
// createAccount hasn't consumed expires: after anonymousReservationTTL if it
// names no DID (createAccount consumes reservations only by DID, so such a
// one is never used, and it also gives way at capacity), and after
// didReservationTTL if it does, which leaves a migration a week between
// publishing the key and creating the account.
const (
	anonymousReservationTTL = 24 * time.Hour
	didReservationTTL       = 7 * 24 * time.Hour
)

const anonymousReservation = "(did IS NULL OR did = '')"

var errReservationCapacity = errors.New("key reservation capacity reached")

// lockReservations serializes reservation admission on table within tx.
// PostgreSQL needs a table lock even when there are no reservations; SQLite
// needs writer intent before reads.
func lockReservations(ctx context.Context, tx *db.DB, table string) error {
	lock := "UPDATE " + table + " SET key_did = key_did WHERE 1 = 0"
	if tx.Client().Dialector.Name() == "postgres" {
		lock = "LOCK TABLE " + table + " IN EXCLUSIVE MODE"
	}
	return tx.Exec(ctx, lock, nil).Error
}

// expireReservations deletes reservations on table that have outlived their
// TTL. A reservation naming a DID may already be published in that DID's
// document, and its key is lost with it, so each one expiring is logged.
func expireReservations(ctx context.Context, tx *db.DB, logger *slog.Logger, table string) error {
	now := time.Now().UTC()
	didCutoff, anonCutoff := now.Add(-didReservationTTL), now.Add(-anonymousReservationTTL)
	const logged = 20
	var expired []struct {
		Did    string
		KeyDid string
	}
	if err := tx.Raw(ctx, "SELECT did, key_did FROM "+table+" WHERE NOT "+anonymousReservation+" AND created_at < ? ORDER BY created_at LIMIT ?", nil, didCutoff, logged+1).Scan(&expired).Error; err != nil {
		return err
	}
	for i, r := range expired {
		if i == logged {
			logger.Warn("more reservations for DIDs expired unconsumed", "table", table)
			break
		}
		logger.Warn("reservation for a DID expired unconsumed; a DID document naming its key can no longer be served", "table", table, "did", r.Did, "key", r.KeyDid)
	}
	return tx.Exec(ctx, "DELETE FROM "+table+" WHERE created_at < ? OR ("+anonymousReservation+" AND created_at < ?)", nil, didCutoff, anonCutoff).Error
}

// makeReservationRoom makes room on table for one more reservation, evicting
// the oldest anonymous ones if it is at capacity, or reports
// errReservationCapacity.
func makeReservationRoom(ctx context.Context, tx *db.DB, table string, capacity int64) error {
	var count int64
	if err := tx.Raw(ctx, "SELECT COUNT(*) FROM "+table, nil).Scan(&count).Error; err != nil {
		return err
	}
	if count < capacity {
		return nil
	}
	need := count - capacity + 1
	result := tx.Exec(ctx, "DELETE FROM "+table+" WHERE key_did IN (SELECT key_did FROM "+table+" WHERE "+anonymousReservation+" ORDER BY created_at, key_did LIMIT ?)", nil, need)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected < need {
		return errReservationCapacity
	}
	return nil
}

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
		if _, err := atmos.ParseDID(*req.Did); err != nil {
			return helpers.InputError(e, nil)
		}
	}
	if !s.allowKeyReservation(e, "signing") {
		return rateLimitExceeded(e)
	}

	unlock := s.lockRepoWrite("reserved-keys")
	defer unlock()
	var keyDid string
	err = s.db.Transaction(ctx, func(tx *db.DB) error {
		if err := lockReservations(ctx, tx, "reserved_keys"); err != nil {
			return err
		}
		if err := expireReservations(ctx, tx, logger, "reserved_keys"); err != nil {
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
		if err := makeReservationRoom(ctx, tx, "reserved_keys", maxReservedSigningKeys); err != nil {
			return err
		}
		k, err := atcrypto.GenerateK256()
		if err != nil {
			return err
		}
		pubKey := k.PublicKey()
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
