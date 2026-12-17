package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

// Space blobs, following the reference PDS's space/getBlob.ts and
// listBlobs.ts at bluesky-social/atproto d4def6e9. A blob is uploaded with
// com.atproto.repo.uploadBlob and belongs to a space once a record there
// references it.

// readBlobBytes reads an account's blob from its storage. A taken-down one is
// missing.
func (s *Server) readBlobBytes(ctx context.Context, did string, c cidutil.Key) ([]byte, bool, error) {
	var blobs []models.Blob
	if err := s.db.Raw(ctx, "SELECT * FROM blobs WHERE did = ? AND cid = ? AND "+blobNotTakenDown, nil, did, c.Bytes(), did, c.String()).Scan(&blobs).Error; err != nil {
		return nil, false, err
	}
	if len(blobs) == 0 {
		return nil, false, nil
	}
	blob := blobs[0]
	switch blob.Storage {
	case "s3":
		if s.s3Config == nil || !s.s3Config.BlobstoreEnabled {
			return nil, false, fmt.Errorf("s3 storage disabled")
		}
		body, err := s.getS3Blob(ctx, did, c)
		if err != nil {
			return nil, false, err
		}
		defer body.Close()
		b, err := io.ReadAll(body)
		return b, err == nil, err
	default:
		return s.storedBlobBytes(ctx, blob.ID)
	}
}

// storedBlobBytes reads a database-backed blob. It is false if the blob was
// freed since its row was read: no parts alone would look like an empty blob.
func (s *Server) storedBlobBytes(ctx context.Context, id uint) ([]byte, bool, error) {
	var parts [][]byte
	if err := s.db.Raw(ctx, `SELECT p.data FROM blobs b LEFT JOIN blob_parts p ON p.blob_id = b.id
		WHERE b.id = ? ORDER BY p.idx`, nil, id).Scan(&parts).Error; err != nil {
		return nil, false, err
	}
	return bytes.Join(parts, nil), len(parts) > 0, nil
}

// assertBlobsUploaded checks every blob a write references was uploaded.
func (st *spaceStore) assertBlobsUploaded(writes []spaceWrite) error {
	for _, w := range writes {
		for _, b := range w.Blobs {
			var n int64
			if err := st.db.Model(&models.Blob{}).Where("did = ? AND cid = ? AND "+blobNotTakenDown, st.did, b.Bytes(), st.did, b.String()).Count(&n).Error; err != nil {
				return err
			}
			if n == 0 {
				return errInvalid("BlobNotFound", "Could not find blob: %s", b)
			}
		}
	}
	return nil
}

// recordBlobs returns the blobs a space record references.
func (st *spaceStore) recordBlobs(recordURI string) ([]string, error) {
	var cids []string
	qerr := st.db.Model(&models.SpaceRecordBlob{}).Where("record_uri = ?", recordURI).Pluck("blob_cid", &cids).Error
	return cids, qerr
}

// gcBlobs deletes blobs no record, public or space, references any more.
func (st *spaceStore) gcBlobs(cids []string) error {
	if len(cids) == 0 {
		return nil
	}
	var index models.PublicBlobIndex
	if err := st.db.Where("did = ?", st.did).Find(&index).Error; err != nil {
		return err
	}
	if !index.Complete {
		// Legacy ref_count values are not authoritative until public records
		// have been indexed. Retain bytes rather than infer absence.
		return nil
	}
	for _, cs := range cids {
		c, err := cidutil.DecodeKey(cs)
		if err != nil {
			continue
		}
		var inPublic int64
		if err := st.db.Model(&models.PublicBlobRef{}).Where("did = ? AND blob_cid = ?", st.did, cs).Count(&inPublic).Error; err != nil {
			return err
		}
		if inPublic > 0 {
			continue
		}
		var inSpaces int64
		if err := st.db.Model(&models.SpaceRecordBlob{}).Where("did = ? AND blob_cid = ?", st.did, cs).Count(&inSpaces).Error; err != nil {
			return err
		}
		if inSpaces > 0 {
			continue
		}
		inS3, err := deleteUnreferencedBlob(st.db, st.did, c)
		if err != nil {
			return err
		}
		if inS3 {
			st.s3Deletes = append(st.s3Deletes, c)
		}
	}
	return nil
}

func (st *spaceStore) listBlobs(uri string, limit int, cursor string) ([]string, error) {
	q := st.db.Table("space_record_blobs AS b").
		Joins("JOIN space_records r ON r.uri = b.record_uri").
		Where("r.did = ? AND r.space = ?", st.did, uri).
		Group("b.blob_cid").Order("b.blob_cid asc").Limit(limit)
	if cursor != "" {
		q = q.Where("b.blob_cid > ?", cursor)
	}
	var cids []string
	qerr := q.Pluck("b.blob_cid", &cids).Error
	return cids, qerr
}

func (st *spaceStore) isBlobInSpace(uri, blobCid string) (bool, error) {
	var n int64
	err := st.db.Table("space_record_blobs AS b").
		Joins("JOIN space_records r ON r.uri = b.record_uri").
		Where("r.did = ? AND r.space = ? AND b.blob_cid = ?", st.did, uri, blobCid).Count(&n).Error
	return n > 0, err
}

func (s *Server) handleSpaceGetBlob(e echo.Context) error {
	p, err := s.spaceExportAuth(e)
	if err != nil {
		return writeSpaceResult(e, nil, err)
	}
	c, err := cidutil.DecodeKey(e.QueryParam("cid"))
	if err != nil {
		return writeSpaceResult(e, nil, errInvalid("", "cid must be a valid cid"))
	}
	// Do not reveal whether an unreferenced blob exists.
	in, err := s.spaceStore(nil, p.repo).isBlobInSpace(p.ref.String(), c.String())
	if err != nil {
		return writeSpaceResult(e, nil, err)
	}
	if !in {
		return writeSpaceResult(e, nil, errInvalid("BlobNotFound", "Blob not found"))
	}
	data, found, err := s.readBlobBytes(e.Request().Context(), p.repo, c)
	if err != nil {
		return writeSpaceResult(e, nil, err)
	}
	if !found {
		return writeSpaceResult(e, nil, errInvalid("BlobNotFound", "Blob not found"))
	}
	h := e.Response().Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", c.String()))
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	return e.Blob(http.StatusOK, "application/octet-stream", data)
}

func (s *Server) handleSpaceListBlobs(e echo.Context) error {
	body, err := func() (any, error) {
		p, err := s.spaceExportAuth(e)
		if err != nil {
			return nil, err
		}
		q := e.QueryParams()
		limit, err := parseLimitParam(q.Get("limit"), 500, 1, 1000)
		if err != nil {
			return nil, err
		}
		cids, err := s.spaceStore(nil, p.repo).listBlobs(p.ref.String(), limit, q.Get("cursor"))
		if err != nil {
			return nil, err
		}
		if cids == nil {
			cids = []string{}
		}
		res := map[string]any{"cids": cids}
		if len(cids) >= limit {
			res["cursor"] = cids[len(cids)-1]
		}
		return res, nil
	}()
	return writeSpaceResult(e, body, err)
}
