package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"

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

	mime := declaredBlobMime(e.Request().Header.Get("content-type"))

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
	mime, err = sniffBlobMime(file, mime)
	if err != nil {
		logger.Error("error sniffing blob type", "error", err)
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
	var spaceRefs int64
	if err := s.db.Raw(ctx, "SELECT COUNT(*) FROM space_record_blobs WHERE did = ? AND blob_cid = ?", nil, urepo.Repo.Did, c.String()).Scan(&spaceRefs).Error; err != nil {
		logger.Error("error reading space blob references", "error", err)
		return helpers.ServerError(e, nil)
	}
	// As in the reference PDS, an upload whose records are already indexed
	// (after an import) is permanent at once; any other waits for the first
	// record write to confirm its type and size.
	untethered := refs == 0 && spaceRefs == 0
	stored, storedMime, err := s.reuseStoredBlob(ctx, urepo.Repo.Did, c, mime, read, untethered)
	if err != nil {
		logger.Error("error reading stored blob", "error", err)
		return helpers.ServerError(e, nil)
	}
	if stored {
		return e.JSON(200, uploadBlobResponse(c, storedMime, read))
	}
	blob := models.Blob{Did: urepo.Repo.Did, Cid: c.Bytes(), RefCount: int(refs), CreatedAt: s.repoman.clock.Next().String(), Storage: "sqlite", MimeType: &mime, Size: &read, Untethered: untethered}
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

	return e.JSON(200, uploadBlobResponse(c, mime, read))
}

func uploadBlobResponse(c cbor.CID, mime string, size int64) ComAtprotoRepoUploadBlobResponse {
	resp := ComAtprotoRepoUploadBlobResponse{}
	resp.Blob.Type = "blob"
	resp.Blob.Ref.Link = c.String()
	resp.Blob.MimeType = mime
	resp.Blob.Size = int(size)
	return resp
}

// genericBlobMime is the type of bytes nothing more is known about.
const genericBlobMime = "application/octet-stream"

// declaredBlobMime is the type a client's Content-Type declares, without
// parameters, as the reference's xrpc-server reads it (normalizeMime). Case
// is kept, as there. A missing or empty type is the generic type.
func declaredBlobMime(contentType string) string {
	base, _, _ := strings.Cut(contentType, ";")
	if base = strings.TrimSpace(base); base != "" {
		return base
	}
	return genericBlobMime
}

// sniffBlobMime returns the type the content's signature names, else the
// type the client declared, as the reference PDS does with file-type.
// net/http's text and unknown verdicts are guesses, not signatures, so they
// defer to the client.
func sniffBlobMime(file io.ReaderAt, declared string) (string, error) {
	head := make([]byte, 512)
	n, err := file.ReadAt(head, 0)
	if err != nil && err != io.EOF {
		return "", err
	}
	sniffed, _, _ := strings.Cut(http.DetectContentType(head[:n]), ";")
	if sniffed == "application/octet-stream" || strings.HasPrefix(sniffed, "text/") {
		return declared, nil
	}
	return sniffed, nil
}

// reuseStoredBlob reports whether the account already stores these bytes,
// so a repeated upload adds no copy, and the type to answer with. The
// caller holds the repository write lock, which garbage collection also
// takes. As in the reference PDS, the first recorded type stands: the
// response repeats it, so the client declares what will be checked. Two
// exceptions: a row from before metadata was kept takes this upload's, and
// an untethered row recorded only as application/octet-stream takes a more
// specific type, so a first upload without one does not fix it for good.
// An upload whose records are already indexed makes the row permanent.
func (s *Server) reuseStoredBlob(ctx context.Context, did string, c cbor.CID, mime string, size int64, untethered bool) (bool, string, error) {
	var n int64
	if err := s.db.Raw(ctx, "SELECT COUNT(*) FROM blobs WHERE did = ? AND cid = ?", nil, did, c.Bytes()).Scan(&n).Error; err != nil {
		return false, "", err
	}
	if n == 0 {
		return false, "", nil
	}
	if err := s.db.Exec(ctx, "UPDATE blobs SET mime_type = ?, size = ?, untethered = ? WHERE did = ? AND cid = ? AND (mime_type IS NULL OR size IS NULL)", nil, mime, size, untethered, did, c.Bytes()).Error; err != nil {
		return false, "", err
	}
	// Media types are case-insensitive (RFC 9110), so the generic type in
	// any case is still the generic type.
	if !strings.EqualFold(mime, genericBlobMime) {
		if err := s.db.Exec(ctx, "UPDATE blobs SET mime_type = ? WHERE did = ? AND cid = ? AND untethered AND LOWER(mime_type) = ?", nil, mime, did, c.Bytes(), genericBlobMime).Error; err != nil {
			return false, "", err
		}
	}
	if !untethered {
		if err := s.db.Exec(ctx, "UPDATE blobs SET untethered = ? WHERE did = ? AND cid = ?", nil, false, did, c.Bytes()).Error; err != nil {
			return false, "", err
		}
	}
	var rows []struct{ MimeType *string }
	if err := s.db.Raw(ctx, "SELECT mime_type FROM blobs WHERE did = ? AND cid = ? ORDER BY id", nil, did, c.Bytes()).Scan(&rows).Error; err != nil {
		return false, "", err
	}
	for _, row := range rows {
		if row.MimeType != nil {
			return true, *row.MimeType, nil
		}
	}
	return true, mime, nil
}
