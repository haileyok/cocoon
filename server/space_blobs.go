package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

// Space blobs, following the reference PDS's space/getBlob.ts and
// listBlobs.ts at bluesky-social/atproto d4def6e9. A blob is uploaded with
// com.atproto.repo.uploadBlob and belongs to a space once a record there
// references it.

// readBlob reads an account's blob from its storage, with the type it was
// uploaded as. The type is empty for a blob uploaded before it was recorded.
func (s *Server) readBlob(ctx context.Context, did string, c cidutil.Key) (data []byte, mimeType string, found bool, err error) {
	var blobs []models.Blob
	if err := s.db.Raw(ctx, "SELECT * FROM blobs WHERE did = ? AND cid = ?", nil, did, c.Bytes()).Scan(&blobs).Error; err != nil {
		return nil, "", false, err
	}
	if len(blobs) == 0 {
		return nil, "", false, nil
	}
	blob := blobs[0]
	if blob.MimeType != nil {
		mimeType = *blob.MimeType
	}
	switch blob.Storage {
	case "s3":
		if s.s3Config == nil || !s.s3Config.BlobstoreEnabled {
			return nil, "", false, fmt.Errorf("s3 storage disabled")
		}
		body, err := s.getS3Blob(ctx, did, c)
		if err != nil {
			return nil, "", false, err
		}
		defer body.Close()
		b, err := io.ReadAll(body)
		return b, mimeType, err == nil, err
	default:
		var parts []models.BlobPart
		if err := s.db.Raw(ctx, "SELECT * FROM blob_parts WHERE blob_id = ? ORDER BY idx", nil, blob.ID).Scan(&parts).Error; err != nil {
			return nil, "", false, err
		}
		var buf bytes.Buffer
		for _, p := range parts {
			buf.Write(p.Data)
		}
		return buf.Bytes(), mimeType, true, nil
	}
}

// maxQueryKeys bounds the keys bound into one statement's IN list.
const maxQueryKeys = 500

// claimBlobs checks the blobs a commit's records name, as the reference's
// verifyBlobAndMakePermanent does: each must have been uploaded, and the first
// record to name an upload must declare the type and size that uploadBlob
// recorded. The upload is permanent from then on, and later records naming it,
// in the same commit too, are only checked for its existence. Uploads from
// before the type and size were recorded can't be compared.
func (st *spaceStore) claimBlobs(writes []spaceWrite) error {
	type upload struct {
		MimeType   *string
		Size       *int64
		Untethered bool
	}
	uploads := make(map[cidutil.Key]*upload) // nil until found
	var cids [][]byte
	for _, w := range writes {
		for _, b := range w.Blobs {
			c := cidutil.KeyOf(b.Ref.CID())
			if _, seen := uploads[c]; !seen {
				uploads[c] = nil
				cids = append(cids, c.Bytes())
			}
		}
	}
	for chunk := range slices.Chunk(cids, maxQueryKeys) {
		var rows []models.Blob
		if err := st.db.Select("cid", "mime_type", "size", "COALESCE(untethered, false) AS untethered").
			Where("did = ? AND cid IN ?", st.did, chunk).Find(&rows).Error; err != nil {
			return err
		}
		for _, r := range rows {
			c, err := cidutil.CastKey(r.Cid)
			if err != nil {
				return err
			}
			// Old databases can hold an upload twice.
			if uploads[c] == nil || r.Untethered {
				uploads[c] = &upload{r.MimeType, r.Size, r.Untethered}
			}
		}
	}
	var claimed [][]byte
	for _, w := range writes {
		for _, b := range w.Blobs {
			c := cidutil.KeyOf(b.Ref.CID())
			up := uploads[c]
			if up == nil {
				return errInvalid("BlobNotFound", "Could not find blob: %s", c)
			}
			if !up.Untethered {
				continue
			}
			if up.MimeType != nil && b.MimeType != *up.MimeType {
				return errInvalid("InvalidMimeType", "Referenced Mimetype does not match stored blob. Expected: %s, Got: %s", *up.MimeType, b.MimeType)
			}
			if up.Size != nil && b.Size != *up.Size {
				return errInvalid("InvalidSize", "Referenced Size does not match stored blob. Expected: %d, Got: %d", *up.Size, b.Size)
			}
			up.Untethered = false
			claimed = append(claimed, c.Bytes())
		}
	}
	for chunk := range slices.Chunk(claimed, maxQueryKeys) {
		if err := st.db.Model(&models.Blob{}).Where("did = ? AND cid IN ?", st.did, chunk).Update("untethered", false).Error; err != nil {
			return err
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
	data, mimeType, found, err := s.readBlob(e.Request().Context(), p.repo, c)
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
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	return e.Blob(http.StatusOK, mimeType, data)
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
