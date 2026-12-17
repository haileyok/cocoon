package server

import (
	"context"
	"fmt"
	"log/slog"
	"slices"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/metrics"
	"github.com/haileyok/cocoon/models"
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
//
// Unlike the reference, a blob the record's previous version already named
// is not checked at all. Clients rewrite whole records (a profile edit
// carries its avatar over), and some accounts name blobs cocoon never
// stored: unfinished migrations, and rows an old reference-counting bug
// deleted. Refusing those would block every edit until the image is
// replaced; they are returned to be counted once the write commits.
// previous must be the committed version's refs, not those of a version an
// earlier write in the same batch produced.
func verifyRecordBlobs(ctx context.Context, tx *db.DB, entry models.Record, previous []cidutil.Key) ([]carriedOverMissing, error) {
	did := entry.Did
	decoded, err := lexdata.DecodeStoredRecord(entry.Value)
	if err != nil {
		return nil, err
	}
	var missing []carriedOverMissing
	checked := make(map[cidutil.Key]bool)
	for _, blob := range lexdata.ExtractBlobs(decoded) {
		c := cidutil.KeyOf(blob.Ref.CID())
		if slices.Contains(previous, c) {
			// A record naming one blob twice carries it over once.
			if checked[c] {
				continue
			}
			checked[c] = true
			var n int64
			if err := tx.Raw(ctx, "SELECT COUNT(*) FROM blobs WHERE did = ? AND cid = ?", nil, did, c.Bytes()).Scan(&n).Error; err != nil {
				return nil, err
			}
			if n == 0 {
				missing = append(missing, carriedOverMissing{did: did, collection: entry.Nsid, rkey: entry.Rkey, cid: c.String()})
			}
			continue
		}
		var rows []struct {
			MimeType   *string
			Size       *int64
			Untethered bool
		}
		if err := tx.Raw(ctx, "SELECT mime_type, size, COALESCE(untethered, false) AS untethered FROM blobs WHERE did = ? AND cid = ? AND "+blobNotTakenDown, nil, did, c.Bytes(), did, c.String()).Scan(&rows).Error; err != nil {
			return nil, err
		}
		if len(rows) == 0 {
			return nil, blobRefError{"BlobNotFound", fmt.Sprintf("Could not find blob: %s", c)}
		}
		for _, row := range rows {
			if !row.Untethered || row.MimeType == nil || row.Size == nil {
				continue
			}
			if blob.MimeType != *row.MimeType {
				return nil, blobRefError{"InvalidMimeType", fmt.Sprintf("Referenced Mimetype does not match stored blob. Expected: %s, Got: %s", *row.MimeType, blob.MimeType)}
			}
			if blob.Size != *row.Size {
				return nil, blobRefError{"InvalidSize", fmt.Sprintf("Referenced Size does not match stored blob. Expected: %d, Got: %d", *row.Size, blob.Size)}
			}
		}
	}
	return missing, nil
}

// carriedOverMissing is a carried-over reference to a blob the account does
// not store. indexRecords keeps those of each path's last write in a batch,
// so each committed record counts a missing blob once.
type carriedOverMissing struct {
	did, collection, rkey, cid string
}

// reportCarriedOverMissing counts and logs the carried-over references a
// committed write kept to blobs the account does not store. Call it only
// after the write commits, so rolled-back writes are not counted.
func reportCarriedOverMissing(missing []carriedOverMissing) {
	for _, m := range missing {
		metrics.BlobVerifyCarriedOverMissing.Inc()
		slog.Default().Debug("record write carries over a reference to a blob the account does not store",
			"did", m.did, "collection", m.collection, "rkey", m.rkey, "cid", m.cid)
	}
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
