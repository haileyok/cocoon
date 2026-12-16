package server

import (
	"context"
	"fmt"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/lexdata"
)

// blobRefError rejects a record write whose blob reference does not match an
// upload, with the reference PDS's error names (BlobNotFound,
// InvalidMimeType, InvalidSize).
type blobRefError struct {
	name string
	msg  string
}

func (e blobRefError) Error() string { return e.msg }

// verifyRecordBlobs checks the blobs a created or updated record names, as
// the reference PDS's verifyBlobAndMakePermanent does: every blob must have
// been uploaded to this account, and while an upload is still untethered
// (no record has referenced it yet) the record must declare the type and
// size uploadBlob recorded. Rows from before that metadata was kept, and
// blobs a record already references, are only checked to exist. Imports do
// not come through here: a migrating account uploads its blobs afterwards.
func verifyRecordBlobs(ctx context.Context, tx *db.DB, did string, value []byte) error {
	decoded, err := lexdata.DecodeStoredRecord(value)
	if err != nil {
		return err
	}
	for _, blob := range lexdata.ExtractBlobs(decoded) {
		c := cidutil.KeyOf(blob.Ref.CID())
		var rows []struct {
			MimeType   *string
			Size       *int64
			Untethered bool
		}
		if err := tx.Raw(ctx, "SELECT mime_type, size, COALESCE(untethered, false) AS untethered FROM blobs WHERE did = ? AND cid = ?", nil, did, c.Bytes()).Scan(&rows).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			return blobRefError{"BlobNotFound", fmt.Sprintf("Could not find blob: %s", c)}
		}
		for _, row := range rows {
			if !row.Untethered || row.MimeType == nil || row.Size == nil {
				continue
			}
			if blob.MimeType != *row.MimeType {
				return blobRefError{"InvalidMimeType", fmt.Sprintf("Referenced Mimetype does not match stored blob. Expected: %s, Got: %s", *row.MimeType, blob.MimeType)}
			}
			if blob.Size != *row.Size {
				return blobRefError{"InvalidSize", fmt.Sprintf("Referenced Size does not match stored blob. Expected: %d, Got: %d", *row.Size, blob.Size)}
			}
		}
	}
	return nil
}

// tetherBlobs marks blobs a committed write references as permanent, so
// later records naming them are not checked against the upload again.
func tetherBlobs(ctx context.Context, tx *db.DB, did string, cids map[cidutil.Key]bool) error {
	for c := range cids {
		if err := tx.Exec(ctx, "UPDATE blobs SET untethered = ? WHERE did = ? AND cid = ? AND untethered", nil, false, did, c.Bytes()).Error; err != nil {
			return err
		}
	}
	return nil
}
