package server

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/filetype"
	"github.com/haileyok/cocoon/internal/sqliteread"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos/cbor"
	"github.com/klauspost/compress/gzip"
	"github.com/klauspost/compress/zlib"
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

	urepo := e.Get("repo").(*models.RepoActor)
	if urepo.Repo.TakenDown() {
		return uploadTakenDown(e)
	}
	declared, err := xrpc.CheckEncoding(e.Request(), "*/*")
	if err != nil {
		return xrpc.Write(e, err)
	}

	// All of it has to be here before any row is written.
	s3Upload := s.s3Config != nil && s.s3Config.BlobstoreEnabled
	spool := uploadSpool{room: &s.readAheads, limit: s.readAheads.usual()}
	defer spool.close()
	if e.Request().ContentLength > uploadMemory {
		if err := spool.toFile(); err != nil {
			return xrpc.InternalError(e, err)
		}
	}
	hash, md5Hash := sha256.New(), md5.New()
	var sum io.Writer = hash
	if s3Upload {
		sum = io.MultiWriter(hash, md5Hash)
		// A slow S3 has uploads wait for it. The other half stays for downloads.
		spool.limit /= 2
	}
	read, err := copyUpload(&spool, sum, e, s.blobUploadLimit())
	if err != nil {
		return xrpc.Write(e, err)
	}
	mime, err := filetype.Detect(&spool)
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("detecting the type of an upload: %w", err))
	}
	if mime == "" {
		mime = declared
	}
	digest := hash.Sum(nil)
	c, err := cidutil.FromSHA256(cbor.CodecRaw, digest)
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
	did := urepo.Repo.Did
	known, err := s.readUploadState(ctx, did, c)
	if err == nil && known.account && !known.takenDown && !known.blobTakenDown && !known.indexed {
		if err := s.preparePublicBlobIndex(ctx, did); err != nil {
			return xrpc.InternalError(e, fmt.Errorf("preparing blob references: %w", err))
		}
		known, err = s.readUploadState(ctx, did, c)
	}
	switch {
	case err != nil:
		return xrpc.InternalError(e, fmt.Errorf("reading an upload's account and references: %w", err))
	case !known.account:
		return xrpc.InvalidRequest(e, "Account not found")
	case known.takenDown:
		return uploadTakenDown(e)
	case known.blobTakenDown:
		return xrpc.InvalidRequest(e, "Blob has been takendown, cannot re-upload")
	}
	// As in the reference PDS, an upload whose records are already indexed
	// (after an import) is permanent at once; any other waits for the first
	// record write to confirm its type and size.
	untethered := !known.inRepo && !known.inSpaces
	if known.stored {
		mime, err := s.reuseStoredBlob(ctx, did, c, mime, read, untethered)
		if err != nil {
			return xrpc.InternalError(e, fmt.Errorf("reading a stored blob: %w", err))
		}
		return e.JSON(200, uploadBlobResponse(c, mime, read))
	}
	var refs int
	if known.inRepo {
		if err := s.db.Raw(ctx, "SELECT COUNT(*) FROM public_blob_refs WHERE did = ? AND blob_cid = ?", nil, did, c.String()).Scan(&refs).Error; err != nil {
			return xrpc.InternalError(e, fmt.Errorf("counting blob references: %w", err))
		}
	}
	blob := models.Blob{Did: did, Cid: c.Bytes(), RefCount: refs, CreatedAt: s.repoman.clock.Next().String(), Storage: "sqlite", MimeType: &mime, Size: &read, Untethered: untethered}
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
		if _, err := svc.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(s.s3Config.Bucket), Key: aws.String(key), Body: io.NewSectionReader(&spool, 0, read)}, s3PutHashed(md5Hash.Sum(nil), digest)); err != nil {
			return xrpc.InternalError(e, fmt.Errorf("uploading a blob to S3: %w", err))
		}
		spool.close()
	}
	if err := s.db.Transaction(ctx, func(tx *db.DB) error {
		id, err := storeBlob(ctx, tx, &blob)
		if err != nil || s3Upload {
			return err
		}
		return storeBlobParts(ctx, tx, id, &spool)
	}); err != nil {
		return xrpc.InternalError(e, fmt.Errorf("storing a blob: %w", err))
	}

	return e.JSON(200, uploadBlobResponse(c, mime, read))
}

// uploadState is what the database says about an upload.
type uploadState struct {
	account, takenDown, blobTakenDown bool
	indexed                           bool // or inRepo isn't known
	inRepo, inSpaces                  bool // whether records name the blob
	stored                            bool
}

// uploadStateQuery counts nothing: an account can have many blobs, and a blob many
// records.
var uploadStateQuery = sqliteread.NewQuery(`SELECT r.takedown_ref,
	EXISTS (SELECT 1 FROM takedowns WHERE did = r.did AND subject = ?),
	EXISTS (SELECT 1 FROM public_blob_indices WHERE did = r.did AND complete),
	EXISTS (SELECT 1 FROM public_blob_refs WHERE did = r.did AND blob_cid = ?),
	EXISTS (SELECT 1 FROM space_record_blobs WHERE did = r.did AND blob_cid = ?),
	EXISTS (SELECT 1 FROM blobs WHERE did = r.did AND cid = ?)
	FROM repos r WHERE r.did = ?`)

func (s *Server) readUploadState(ctx context.Context, did string, c cbor.CID) (uploadState, error) {
	rows, err := s.db.ReadAll(ctx, uploadStateQuery, c.String(), c.String(), c.String(), c.Bytes(), did)
	if err != nil {
		return uploadState{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		return uploadState{}, nil
	}
	return uploadState{
		account: true, takenDown: rows.StringPtr() != nil, blobTakenDown: rows.Bool(),
		indexed: rows.Bool(), inRepo: rows.Bool(), inSpaces: rows.Bool(), stored: rows.Bool(),
	}, nil
}

// storeBlob inserts the row of a new blob, and returns its id.
func storeBlob(ctx context.Context, tx *db.DB, b *models.Blob) (int64, error) {
	ids, err := tx.Strings(ctx, `INSERT INTO blobs (created_at, did, cid, ref_count, storage, mime_type, size, untethered)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`, b.CreatedAt, b.Did, b.Cid, b.RefCount, b.Storage, *b.MimeType, *b.Size, b.Untethered)
	if err != nil {
		return 0, err
	}
	if len(ids) != 1 {
		return 0, fmt.Errorf("%d rows for a new blob", len(ids))
	}
	return strconv.ParseInt(ids[0], 10, 64)
}

// uploadStatementParts is how many parts of a blob one statement stores: a
// megabyte.
const uploadStatementParts = 16

var uploadBuffers = sync.Pool{New: func() any { return new([uploadStatementParts * blockSize]byte) }}

func storeBlobParts(ctx context.Context, tx *db.DB, id int64, spool *uploadSpool) error {
	exec := func(query string, args ...any) (int64, error) { return tx.Do(ctx, query, args...) }
	parts := make([][]byte, 0, uploadStatementParts)
	var buf []byte
	if spool.file != nil {
		b := uploadBuffers.Get().(*[uploadStatementParts * blockSize]byte)
		defer uploadBuffers.Put(b)
		buf = b[:]
	}
	for first := 0; int64(first)*blockSize < spool.size; first += len(parts) {
		var err error
		if parts, err = spool.parts(parts[:0], first, buf); err != nil {
			return err
		}
		if _, err := insertRows(exec, "blob_parts (blob_id, idx, data)", "(?, ?, ?)", "", len(parts), func(i int) []any {
			return []any{id, first + i, parts[i]}
		}); err != nil {
			return err
		}
	}
	return nil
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

// copyUpload copies the request's body to spool and sum, decoded, and returns its size.
// The error is the one to answer with. More than limit bytes are refused, before
// decoding or after.
func copyUpload(spool *uploadSpool, sum io.Writer, e echo.Context, limit int64) (int64, error) {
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
		n, err = spool.fill(io.LimitReader(body, limit+1), sum)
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

// reuseStoredBlob is for an upload of bytes that the account already stores, so
// that it adds no copy. It returns the type to answer with. The caller holds the
// repository write lock, which garbage collection also takes.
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
func (s *Server) reuseStoredBlob(ctx context.Context, did string, c cbor.CID, mime string, size int64, untethered bool) (string, error) {
	if err := s.db.Exec(ctx, "UPDATE blobs SET mime_type = ?, size = ?, untethered = ? WHERE did = ? AND cid = ? AND (mime_type IS NULL OR size IS NULL)", nil, mime, size, untethered, did, c.Bytes()).Error; err != nil {
		return "", err
	}
	// Media types are case-insensitive (RFC 9110), so the generic type in
	// any case is still the generic type.
	if !strings.EqualFold(mime, genericBlobMime) {
		if err := s.db.Exec(ctx, "UPDATE blobs SET mime_type = ? WHERE did = ? AND cid = ? AND untethered AND LOWER(mime_type) = ?", nil, mime, did, c.Bytes(), genericBlobMime).Error; err != nil {
			return "", err
		}
	}
	if !untethered {
		if err := s.db.Exec(ctx, "UPDATE blobs SET untethered = ? WHERE did = ? AND cid = ?", nil, false, did, c.Bytes()).Error; err != nil {
			return "", err
		}
	}
	var recorded []string
	if err := s.db.Raw(ctx, "SELECT mime_type FROM blobs WHERE did = ? AND cid = ? AND untethered AND mime_type IS NOT NULL ORDER BY id", nil, did, c.Bytes()).Scan(&recorded).Error; err != nil {
		return "", err
	}
	if len(recorded) > 0 {
		return recorded[0], nil
	}
	return mime, nil
}
