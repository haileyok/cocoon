package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/filetype"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos/cbor"
	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zlib"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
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

	urepo := e.Get("repo").(*models.RepoActor)
	if urepo.Repo.TakenDown() {
		return uploadTakenDown(e)
	}
	declared, err := xrpc.CheckEncoding(e.Request(), "*/*")
	if err != nil {
		return xrpc.Write(e, err)
	}

	// Spool and hash with bounded memory before creating any persistent rows.
	// The same seekable file supports S3 signing/retries without a RAM copy.
	file, err := os.CreateTemp("", "cocoon-upload-*")
	if err != nil {
		return xrpc.InternalError(e, err)
	}
	defer os.Remove(file.Name())
	defer file.Close()
	hash := sha256.New()
	read, err := copyUpload(io.MultiWriter(file, hash), e, s.blobUploadLimit())
	if err != nil {
		return xrpc.Write(e, err)
	}
	mime, err := filetype.Detect(file)
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("detecting the type of an upload: %w", err))
	}
	if mime == "" {
		mime = declared
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return xrpc.InternalError(e, fmt.Errorf("rewinding an upload: %w", err))
	}
	c, err := cidutil.FromSHA256(cbor.CodecRaw, hash.Sum(nil))
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("encoding a blob's digest: %w", err))
	}

	unlock, err := s.lockRepo(ctx, urepo.Repo.Did)
	if err != nil {
		return xrpc.Write(e, err)
	}
	defer unlock()
	// Deletion may have committed while authentication/spooling ran. Never
	// recreate payload or index rows for an account that no longer exists.
	urepo, err = s.getRepoActorByDid(ctx, urepo.Repo.Did)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return xrpc.InvalidRequest(e, "Account not found")
	} else if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("reading an uploader's account: %w", err))
	}
	if urepo.Repo.TakenDown() {
		return uploadTakenDown(e)
	}
	if ref, err := s.takedownOf(ctx, urepo.Repo.Did, c.String()); err != nil {
		return xrpc.InternalError(e, err)
	} else if ref != nil {
		return xrpc.InvalidRequest(e, "Blob has been takendown, cannot re-upload")
	}
	if err := s.preparePublicBlobIndex(ctx, urepo.Repo.Did); err != nil {
		return xrpc.InternalError(e, fmt.Errorf("preparing blob references: %w", err))
	}
	var refs int64
	if err := s.db.Raw(ctx, "SELECT COUNT(*) FROM public_blob_refs WHERE did = ? AND blob_cid = ?", nil, urepo.Repo.Did, c.String()).Scan(&refs).Error; err != nil {
		return xrpc.InternalError(e, fmt.Errorf("reading blob references: %w", err))
	}
	var spaceRefs int64
	if err := s.db.Raw(ctx, "SELECT COUNT(*) FROM space_record_blobs WHERE did = ? AND blob_cid = ?", nil, urepo.Repo.Did, c.String()).Scan(&spaceRefs).Error; err != nil {
		return xrpc.InternalError(e, fmt.Errorf("reading space blob references: %w", err))
	}
	// As in the reference PDS, an upload whose records are already indexed
	// (after an import) is permanent at once; any other waits for the first
	// record write to confirm its type and size.
	untethered := refs == 0 && spaceRefs == 0
	stored, storedMime, err := s.reuseStoredBlob(ctx, urepo.Repo.Did, c, mime, read, untethered)
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("reading a stored blob: %w", err))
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
			return xrpc.InternalError(e, err)
		}
		// A queued delete of this key would remove the new upload.
		if s.s3Pending.has(blob.Did, cidutil.KeyOf(c)) {
			e.Response().Header().Set("Retry-After", "1")
			return xrpc.Fail(e, http.StatusServiceUnavailable, "BlobPendingDeletion", "This file is being removed from storage. Try again shortly.")
		}
		key := s3BlobKey(blob.Did, cidutil.KeyOf(c))
		// Do not delete on failure: a lost PUT/COMMIT acknowledgment or a
		// concurrent publisher may leave a successful upload using this key.
		if _, err := svc.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(s.s3Config.Bucket), Key: aws.String(key), Body: file}, s3PutObjectOptions); err != nil {
			return xrpc.InternalError(e, fmt.Errorf("uploading a blob to S3: %w", err))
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
		return xrpc.InternalError(e, fmt.Errorf("storing a blob: %w", err))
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

func uploadTakenDown(e echo.Context) error {
	return xrpc.Fail(e, http.StatusUnauthorized, "AccountTakedown", "Account has been taken down")
}

// copyUpload copies the request's body to w, decoded, and returns its size. The
// error is the one to answer with. More than limit bytes are refused, before
// decoding or after.
func copyUpload(w io.Writer, e echo.Context, limit int64) (int64, error) {
	r := e.Request()
	tooLarge := func() error {
		// Wrapped response writers hide net/http's requestTooLarge hook.
		// Avoid draining unread HTTP/1 bytes before sending the rejection.
		if r.ProtoMajor == 1 {
			e.Response().Header().Set("Connection", "close")
		}
		return xrpc.NewError(http.StatusRequestEntityTooLarge, "PayloadTooLarge", "request entity too large")
	}
	if r.ContentLength > limit {
		return 0, tooLarge()
	}
	// net/http closes the request body. Closing it here can block draining an
	// unfinished upload before our temporary file is removed.
	raw := http.MaxBytesReader(e.Response(), r.Body, limit)
	var n int64
	body, err := decodeUpload(raw, r.Header.Values("Content-Encoding"))
	if err == nil {
		n, err = io.Copy(w, io.LimitReader(body, limit+1))
	}
	var known *xrpc.Error
	var tooLong *http.MaxBytesError
	var disk *fs.PathError
	switch {
	case errors.As(err, &tooLong), n > limit:
		return 0, tooLarge()
	case errors.As(err, &known), err == nil:
		return n, err
	case errors.As(err, &disk):
		return 0, xrpc.ErrInternal(fmt.Errorf("storing an upload: %w", err))
	}
	// The client sent less than it announced, or not what it announced.
	return 0, xrpc.ErrInvalidRequest("could not read the request body").Wrap(err)
}

// decodeUpload undoes a Content-Encoding, so that a blob's CID is that of the
// file. The reference knows Brotli too, and several encodings on top of each
// other; those get its answer to an encoding it doesn't know.
func decodeUpload(body io.Reader, encodings []string) (io.Reader, error) {
	switch strings.ToLower(strings.TrimSpace(strings.Join(encodings, ","))) {
	case "", "identity":
		return body, nil
	case "gzip", "x-gzip":
		return gzip.NewReader(body)
	case "deflate":
		return zlib.NewReader(body)
	}
	return nil, xrpc.NewError(http.StatusUnsupportedMediaType, "UnsupportedMediaType", "unsupported content-encoding")
}

// genericBlobMime is the type of bytes nothing more is known about.
const genericBlobMime = "application/octet-stream"

// reuseStoredBlob reports whether the account already stores these bytes,
// so a repeated upload adds no copy, and the type to answer with. The
// caller holds the repository write lock, which garbage collection also
// takes.
//
// As in the reference PDS, the first recorded type stands, with two
// exceptions: a row from before metadata was kept takes this upload's, and
// an untethered row recorded only as application/octet-stream takes a more
// specific type, so a first upload without one does not fix it for good.
// The answer is this upload's type, as there, once a record names the blob.
// Until then it is the recorded type: the first record has to declare that
// one, and the reference refuses a record with the type that it answered.
//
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
	var recorded []string
	if err := s.db.Raw(ctx, "SELECT mime_type FROM blobs WHERE did = ? AND cid = ? AND untethered AND mime_type IS NOT NULL ORDER BY id", nil, did, c.Bytes()).Scan(&recorded).Error; err != nil {
		return false, "", err
	}
	if len(recorded) > 0 {
		return true, recorded[0], nil
	}
	return true, mime, nil
}
