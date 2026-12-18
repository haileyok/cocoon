package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/sqliteread"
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

	if blob.Storage == "s3" && e.Request().Method != http.MethodHead && s.s3Config != nil && s.s3Config.BlobstoreEnabled &&
		s.s3Config.CDNUrl != "" && blob.HiddenKey == "" {
		e.Response().Header().Set(echo.HeaderCacheControl, "no-store")
		return e.Redirect(http.StatusTemporaryRedirect, s.s3Config.CDNUrl+"/"+s3BlobKey(repo.Did, c))
	}
	return s.sendBlob(e, repo.Did, c, blob)
}

// sendBlob answers with a blob of the account did. What a client that reads
// slowly holds of it in memory doesn't depend on its size.
func (s *Server) sendBlob(e echo.Context, did string, c cidutil.Key, blob *blobInfo) error {
	ctx := e.Request().Context()
	head := e.Request().Method == http.MethodHead
	var send func() error
	switch {
	case head:
		// The answer is in the metadata; the bytes are not read.
		send = func() error { return e.NoContent(http.StatusOK) }
	case blob.Storage == "sqlite":
		// The first page comes before the headers, so that an error can still
		// be answered.
		body, err := s.openStoredBlob(ctx, blob.ID, blob.Size)
		if err != nil {
			return xrpc.Write(e, err)
		}
		defer body.close()
		send = func() error { return body.send(e) }
	case blob.Storage == "s3":
		if s.s3Config == nil || !s.s3Config.BlobstoreEnabled {
			return xrpc.InternalError(e, errors.New("the blob is on S3, which is not configured"))
		}
		key := blob.HiddenKey
		if key == "" {
			key = s3BlobKey(did, c)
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
	h := e.Response().Header()
	h.Set(echo.HeaderXContentTypeOptions, "nosniff")
	h.Set(echo.HeaderContentDisposition, fmt.Sprintf("attachment; filename=%q", c.String()))
	h.Set(echo.HeaderContentSecurityPolicy, "default-src 'none'; sandbox")
	h.Set(echo.HeaderContentType, blob.contentType())
	if blob.Size != nil {
		h.Set(echo.HeaderContentLength, strconv.FormatInt(*blob.Size, 10))
	}
	return send()
}

// blobInfo is what is known of an uploaded blob without its bytes.
type blobInfo struct {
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
func (b *blobInfo) contentType() string {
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

// A size of -1 isn't known. On PostgreSQL a sum of lengths would be a numeric.
const selectBlob = `SELECT id, storage, mime_type,
		COALESCE(size, CAST((SELECT SUM(LENGTH(data)) FROM blob_parts WHERE blob_id = blobs.id) AS BIGINT), -1),
		t.did IS NOT NULL, COALESCE(t.s3_key, '')
	FROM blobs LEFT JOIN takedowns t ON t.did = blobs.did AND t.subject = ?
	WHERE blobs.did = ? AND cid = ? `

var (
	blobQuery       = sqliteread.NewQuery(selectBlob + `ORDER BY id LIMIT 1`)
	publicBlobQuery = sqliteread.NewQuery(selectBlob + `AND EXISTS (
		SELECT 1 FROM public_blob_refs WHERE did = blobs.did AND blob_cid = ?
	) ORDER BY id LIMIT 1`)
)

// getBlob returns the account's blob, or errBlobNotFound. Whether the client may
// have it is for the caller to find out, also if it is TakenDown.
func (s *Server) getBlob(ctx context.Context, did string, c cidutil.Key) (*blobInfo, error) {
	return s.queryBlob(ctx, blobQuery, c.String(), did, c.Bytes())
}

func (s *Server) queryBlob(ctx context.Context, query *sqliteread.Query, args ...any) (*blobInfo, error) {
	rows, err := s.db.ReadAll(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("looking up blob: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, errBlobNotFound
	}
	blob := &blobInfo{ID: uint(rows.Int()), Storage: rows.String(), MimeType: rows.StringPtr()}
	if size := rows.Int(); size >= 0 {
		blob.Size = &size
	}
	blob.TakenDown, blob.HiddenKey = rows.Bool(), rows.String()
	return blob, nil
}

// getPublicBlob returns the account's blob, or errBlobNotFound if there is none
// that anyone may read. It goes by the same references as listBlobs: an upload
// alone isn't public. The caller has to look at TakenDown.
func (s *Server) getPublicBlob(ctx context.Context, did string, c cidutil.Key) (*blobInfo, error) {
	return readRepo(ctx, s, did, func() (*blobInfo, error) {
		return s.queryBlob(ctx, publicBlobQuery, c.String(), did, c.Bytes(), c.String())
	})
}

// blobPageParts is how many parts of a blob are read at a time. They just fit
// into a read buffer of 1 MB, the largest that is used again.
const (
	blobPageParts = 15
	blobPageBytes = 1 << 20
)

var blobPageQuery = sqliteread.NewQuery(`SELECT p.idx, p.data FROM blobs b LEFT JOIN blob_parts p ON p.blob_id = b.id AND p.idx > ?
	WHERE b.id = ? ORDER BY p.idx LIMIT ?`)

// storedBlob is a database-backed blob while it is sent, which is done as the
// client takes it, one page at a time: nothing is open in the database meanwhile,
// which would keep SQLite from reusing its WAL, and a slow client holds one page.
// The pages count as read ahead. While that has no room, a page is a single part.
type storedBlob struct {
	s     *Server
	id    uint
	size  *int64
	room  bool
	parts [][]byte // the next page
	last  int64    // the number of its last part
	end   bool     // there is none after it
	rows  *sqliteread.Rows
}

// openStoredBlob reads the first page. The caller has to close the blob.
func (s *Server) openStoredBlob(ctx context.Context, id uint, size *int64) (*storedBlob, error) {
	b := &storedBlob{s: s, id: id, size: size, last: -1, room: s.readAheads.takeMemory(blobPageBytes, s.readAheads.usual())}
	if err := b.next(ctx); err != nil {
		b.close()
		return nil, err
	}
	return b, nil
}

// next reads the parts after the last. The statement finds the blob, too, so one
// that was freed meanwhile is errBlobNotFound and not at its end.
func (b *storedBlob) next(ctx context.Context) error {
	limit := blobPageParts
	if !b.room {
		limit = 1
	}
	rows, err := b.s.db.ReadAll(ctx, blobPageQuery, b.last, int64(b.id), limit)
	if err != nil {
		return fmt.Errorf("reading blob: %w", err)
	}
	b.parts, b.end, b.rows = b.parts[:0], rows.Len() < limit, rows
	if rows.Len() == 0 {
		return errBlobNotFound
	}
	for rows.Next() {
		idx, data := rows.StringPtr(), rows.Bytes()
		if idx == nil { // no parts, or none after the last
			b.end = true
			break
		}
		n, err := strconv.ParseInt(*idx, 10, 64)
		if err != nil {
			return err
		}
		b.last = n
		b.parts = append(b.parts, data)
	}
	if !b.room { // keep the part and not the buffer, which is larger
		for i := range b.parts {
			b.parts[i] = bytes.Clone(b.parts[i])
		}
		b.freePage()
	}
	return nil
}

func (b *storedBlob) freePage() {
	if b.rows != nil {
		b.rows.Close()
		b.rows = nil
	}
}

func (b *storedBlob) close() {
	b.freePage()
	if b.room {
		b.s.readAheads.giveMemory(blobPageBytes)
		b.room = false
	}
}

// send answers with the blob. It can be freed meanwhile, which breaks the
// response off.
func (b *storedBlob) send(e echo.Context) error {
	res := e.Response()
	res.WriteHeader(http.StatusOK)
	var sent int64
	for {
		for _, data := range b.parts {
			if _, err := res.Write(data); err != nil {
				return nil // the client went away
			}
			sent += int64(len(data))
		}
		b.freePage()
		if b.end {
			break
		}
		if err := b.next(e.Request().Context()); err != nil {
			b.s.abortResponse(e, err)
		}
	}
	// An account's deletion takes its parts away a few at a time.
	if b.size != nil && sent != *b.size {
		b.s.abortResponse(e, fmt.Errorf("only %d of the blob's %d bytes are left", sent, *b.size))
	}
	return nil
}
