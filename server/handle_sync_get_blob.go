package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
)

// errBlobNotFound is the answer for a blob that no public record refers to, or
// whose bytes aren't here.
var errBlobNotFound = xrpc.NewError(http.StatusBadRequest, "BlobNotFound", "Blob not found")

func (s *Server) handleSyncGetBlob(e echo.Context) error {
	ctx := e.Request().Context()

	params, err := xrpc.GetParams(e, "com.atproto.sync.getBlob")
	if err != nil {
		return xrpc.Write(e, err)
	}
	// A key, so a well-formed CID cocoon can't store (a CIDv0, say) is looked
	// up and not found.
	c, err := cidutil.ParseKey(params.String("cid"))
	if err != nil {
		return xrpc.InvalidRequest(e, "Invalid CID")
	}
	repo, err := s.repoForRead(e, params.String("did"))
	if err != nil {
		return xrpc.Write(e, err)
	}
	blob, err := s.getPublicBlob(ctx, repo.Did, c)
	if err != nil {
		return xrpc.Write(e, err)
	}
	if blob.TakenDown {
		if operator, err := s.readerIsOperator(e); err != nil {
			return xrpc.Write(e, err)
		} else if !operator {
			// The reference doesn't name this error BlobNotFound.
			return xrpc.InvalidRequest(e, "Blob not found")
		}
	}

	h := e.Response().Header()
	head := e.Request().Method == http.MethodHead
	if blob.Storage == "s3" && !head {
		if s.s3Config == nil || !s.s3Config.BlobstoreEnabled {
			return xrpc.InternalError(e, errors.New("the blob is on S3, which is not configured"))
		}
		if s.s3Config.CDNUrl != "" && blob.HiddenKey == "" {
			h.Set(echo.HeaderCacheControl, "no-store")
			return e.Redirect(http.StatusTemporaryRedirect, s.s3Config.CDNUrl+"/"+s3BlobKey(repo.Did, c))
		}
	}

	var send func() error
	switch {
	case head:
		// The answer is in the metadata; the bytes are not read.
		send = func() error { return e.NoContent(http.StatusOK) }
	case blob.Storage == "sqlite":
		body := newReadAhead(ctx, func(ctx context.Context, w io.Writer) error { return s.writeStoredBlob(ctx, w, blob.ID) })
		defer body.stop()
		if err := body.wait(); err != nil {
			return xrpc.Write(e, err)
		}
		send = func() error { return s.sendReadAhead(e, blob.contentType(), body) }
	case blob.Storage == "s3":
		key := blob.HiddenKey
		if key == "" {
			key = s3BlobKey(repo.Did, c)
		}
		body, err := s.getS3Object(ctx, key)
		if isS3NoSuchKey(err) {
			return xrpc.Write(e, errBlobNotFound)
		}
		if err != nil {
			return xrpc.InternalError(e, fmt.Errorf("reading blob from S3: %w", err))
		}
		defer body.Close()
		send = func() error {
			e.Response().WriteHeader(http.StatusOK)
			if _, err := io.Copy(e.Response(), body); err != nil {
				s.abortResponse(e, err)
			}
			return nil
		}
	default:
		return xrpc.InternalError(e, fmt.Errorf("blob has unknown storage %q", blob.Storage))
	}

	// An uploaded file can claim to be HTML, SVG or anything else. These
	// headers, the reference's, keep it from running as a page of this
	// origin: the browser must not guess another type, it downloads the file
	// instead of showing it, and if it did show it, it would be in a sandbox
	// that allows nothing.
	h.Set(echo.HeaderXContentTypeOptions, "nosniff")
	h.Set(echo.HeaderContentDisposition, fmt.Sprintf("attachment; filename=%q", c.String()))
	h.Set(echo.HeaderContentSecurityPolicy, "default-src 'none'; sandbox")
	h.Set(echo.HeaderContentType, blob.contentType())
	if blob.Size != nil {
		h.Set(echo.HeaderContentLength, strconv.FormatInt(*blob.Size, 10))
	}
	return send()
}

// publicBlob is an uploaded blob that a public record refers to.
type publicBlob struct {
	ID       uint
	Storage  string
	MimeType *string // nil if it was uploaded before types were kept
	Size     *int64  // nil if it isn't known without reading it
	// TakenDown blobs are for the operator only. HiddenKey is where S3 has one.
	TakenDown bool
	HiddenKey string
}

// contentType is the type to send the blob as. The reference's server takes text
// to be UTF-8 where the type doesn't say (Express and its mime package, which
// tell text by these prefixes).
func (b *publicBlob) contentType() string {
	if b.MimeType == nil || *b.MimeType == "" {
		return genericBlobMime
	}
	t := *b.MimeType
	if strings.Contains(strings.ToLower(t), "charset") {
		return t
	}
	for _, text := range []string{"text/", "application/javascript", "application/json"} {
		if strings.HasPrefix(t, text) {
			return t + "; charset=utf-8"
		}
	}
	return t
}

// getPublicBlob returns the account's blob, or errBlobNotFound if there is none
// that anyone may read. It goes by the same references as listBlobs: an upload
// alone isn't public. The caller has to look at TakenDown.
func (s *Server) getPublicBlob(ctx context.Context, did string, c cidutil.Key) (*publicBlob, error) {
	blob, err := readRepo(ctx, s, did, func() (blob publicBlob, err error) {
		err = s.db.Raw(ctx, `SELECT id, storage, mime_type,
			COALESCE(size, (SELECT SUM(LENGTH(data)) FROM blob_parts WHERE blob_id = blobs.id)) AS size,
			t.did IS NOT NULL AS taken_down, COALESCE(t.s3_key, '') AS hidden_key
		FROM blobs LEFT JOIN takedowns t ON t.did = blobs.did AND t.subject = ?
		WHERE blobs.did = ? AND cid = ? AND EXISTS (
			SELECT 1 FROM public_blob_refs WHERE did = blobs.did AND blob_cid = ?
		) ORDER BY id LIMIT 1`, nil, c.String(), did, c.Bytes(), c.String()).Scan(&blob).Error
		return blob, err
	})
	if err != nil {
		return nil, fmt.Errorf("looking up blob: %w", err)
	}
	if blob.ID == 0 {
		return nil, errBlobNotFound
	}
	return &blob, nil
}

// writeStoredBlob writes a database-backed blob to w. The parts are read in the
// statement that finds the blob, so one that was freed since it was looked up
// is errBlobNotFound and not an empty file.
func (s *Server) writeStoredBlob(ctx context.Context, w io.Writer, id uint) error {
	rows, err := s.db.Raw(ctx, `SELECT p.data FROM blobs b LEFT JOIN blob_parts p ON p.blob_id = b.id
		WHERE b.id = ? ORDER BY p.idx`, nil, id).Rows()
	if err != nil {
		return fmt.Errorf("reading blob: %w", err)
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		found = true
		var data sql.RawBytes
		if err := rows.Scan(&data); err != nil {
			return fmt.Errorf("reading blob: %w", err)
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("reading blob: %w", err)
	}
	if !found {
		return errBlobNotFound
	}
	return nil
}
