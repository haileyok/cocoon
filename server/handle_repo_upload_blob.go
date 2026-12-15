package server

import (
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"os"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos/cbor"
	"github.com/labstack/echo/v4"
)

const (
	blockSize                    = 0x10000
	DefaultBlobUploadLimit int64 = 300 * 1024 * 1024
)

// blobUploadLimit returns the effective maximum blob size in bytes.
func (s *Server) blobUploadLimit() int64 {
	if s.config.BlobUploadLimit == 0 {
		return DefaultBlobUploadLimit
	}
	return s.config.BlobUploadLimit
}

type ComAtprotoRepoUploadBlobResponse struct {
	Blob struct {
		Type string `json:"$type"`
		Ref  struct {
			Link string `json:"$link"`
		} `json:"ref"`
		MimeType string `json:"mimeType"`
		Size     int    `json:"size"`
	} `json:"blob"`
}

func (s *Server) handleRepoUploadBlob(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleRepoUploadBlob")

	urepo := e.Get("repo").(*models.RepoActor)
	if urepo.Repo.TakenDown() {
		return helpers.InputError(e, to.StringPtr("AccountTakedown"))
	}

	mime := e.Request().Header.Get("content-type")
	if mime == "" {
		mime = "application/octet-stream"
	}

	limit := s.blobUploadLimit()
	if e.Request().ContentLength > limit {
		if e.Request().ProtoMajor == 1 {
			e.Response().Header().Set("Connection", "close")
		}
		return helpers.InputError(e, to.StringPtr("BlobTooLarge"))
	}
	// Spool and hash with bounded memory before creating any persistent rows.
	// The same seekable file supports S3 signing/retries without a RAM copy.
	file, err := os.CreateTemp("", "cocoon-upload-*")
	if err != nil {
		logger.Error("error creating upload file", "error", err)
		return helpers.ServerError(e, nil)
	}
	defer os.Remove(file.Name())
	defer file.Close()
	hash := sha256.New()
	// net/http closes the request body. Closing it here can block draining an
	// unfinished upload before our temporary file is removed.
	body := http.MaxBytesReader(e.Response(), e.Request().Body, limit)
	read, err := io.Copy(io.MultiWriter(file, hash), body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			// Wrapped response writers hide net/http's requestTooLarge hook.
			// Avoid draining unread HTTP/1 bytes before sending the rejection.
			if e.Request().ProtoMajor == 1 {
				e.Response().Header().Set("Connection", "close")
			}
			return helpers.InputError(e, to.StringPtr("BlobTooLarge"))
		}
		logger.Error("error reading blob", "error", err)
		return helpers.ServerError(e, nil)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		logger.Error("error rewinding upload", "error", err)
		return helpers.ServerError(e, nil)
	}
	c, err := cidutil.FromSHA256(cbor.CodecRaw, hash.Sum(nil))
	if err != nil {
		logger.Error("error encoding blob digest", "error", err)
		return helpers.ServerError(e, nil)
	}

	unlock := s.lockRepoWrite(urepo.Repo.Did)
	defer unlock()
	// Deletion may have committed while authentication/spooling ran. Never
	// recreate payload or index rows for an account that no longer exists.
	urepo, err = s.getRepoActorByDid(ctx, urepo.Repo.Did)
	if err != nil {
		return helpers.InputError(e, nil)
	}
	if urepo.Repo.TakenDown() {
		return helpers.InputError(e, to.StringPtr("AccountTakedown"))
	}
	if err := s.preparePublicBlobIndex(ctx, urepo.Repo.Did); err != nil {
		logger.Error("error preparing blob references", "error", err)
		return helpers.ServerError(e, nil)
	}
	var refs int64
	if err := s.db.Raw(ctx, "SELECT COUNT(*) FROM public_blob_refs WHERE did = ? AND blob_cid = ?", nil, urepo.Repo.Did, c.String()).Scan(&refs).Error; err != nil {
		logger.Error("error reading blob references", "error", err)
		return helpers.ServerError(e, nil)
	}
	blob := models.Blob{Did: urepo.Repo.Did, Cid: c.Bytes(), RefCount: int(refs), CreatedAt: s.repoman.clock.Next().String(), Storage: "sqlite"}
	s3Upload := s.s3Config != nil && s.s3Config.BlobstoreEnabled
	if s3Upload {
		blob.Storage = "s3"
		svc, err := s.s3Client(ctx)
		if err != nil {
			return helpers.ServerError(e, nil)
		}
		// A queued delete of this key would remove the new upload.
		if s.s3Pending.has(blob.Did, cidutil.KeyOf(c)) {
			e.Response().Header().Set("Retry-After", "1")
			return e.JSON(http.StatusServiceUnavailable, map[string]string{"error": "BlobPendingDeletion", "message": "This file is being removed from storage. Try again shortly."})
		}
		key := s3BlobKey(blob.Did, cidutil.KeyOf(c))
		// Do not delete on failure: a lost PUT/COMMIT acknowledgment or a
		// concurrent publisher may leave a successful upload using this key.
		if _, err := svc.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(s.s3Config.Bucket), Key: aws.String(key), Body: file}, s3PutObjectOptions); err != nil {
			logger.Error("error uploading blob to s3", "error", err)
			return helpers.ServerError(e, nil)
		}
	}
	if err := s.db.Transaction(ctx, func(tx *db.DB) error {
		if err := tx.Create(ctx, &blob, nil).Error; err != nil {
			return err
		}
		if s3Upload {
			return nil
		}
		buf := make([]byte, blockSize)
		for part := 0; ; part++ {
			n, err := io.ReadFull(file, buf)
			if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
				return err
			}
			if n > 0 {
				if err := tx.Create(ctx, &models.BlobPart{BlobID: blob.ID, Idx: part, Data: buf[:n]}, nil).Error; err != nil {
					return err
				}
			}
			if err != nil {
				return nil
			}
		}
	}); err != nil {
		logger.Error("error persisting blob", "error", err)
		return helpers.ServerError(e, nil)
	}

	resp := ComAtprotoRepoUploadBlobResponse{}
	resp.Blob.Type = "blob"
	resp.Blob.Ref.Link = c.String()
	resp.Blob.MimeType = mime
	resp.Blob.Size = int(read)

	return e.JSON(200, resp)
}
