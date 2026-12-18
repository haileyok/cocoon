package server

import (
	"context"
	"crypto/rand"
	"fmt"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos"
	"gorm.io/gorm/clause"
)

// Takedowns of single records and blobs. An account's own is in its row
// (setRepoTakedown).
//
// As in the reference, a taken-down record is missing from getRecord and
// listRecords and isn't used as a lexicon, and a taken-down blob can't be read,
// uploaded again or put in another record. The repo doesn't change: exports,
// sync.getRecord and the firehose still have the record.
//
// Unlike in the reference, getRecord and getBlob still show one to the operator
// (readerIsOperator).

// Conditions for a query on an account's blobs or records. Both are one lookup
// a query, whatever it returns.
const (
	// for one blob or record. It takes the account's DID and the subject (see
	// models.Takedown): the blob's CID as text, or the record's path.
	notTakenDown = "NOT EXISTS (SELECT 1 FROM takedowns WHERE did = ? AND subject = ?)"
	// for any number of records. It takes the account's DID twice. Hardly any account has
	// a takedown, and to put a path together for each record is a fifth of listRecords' query.
	recordNotTakenDown = "(NOT EXISTS (SELECT 1 FROM takedowns WHERE did = ?) OR nsid || '/' || rkey NOT IN (SELECT subject FROM takedowns WHERE did = ?))"
)

// takedownRef is what is stored for a takedown.
func takedownRef(ref *string) string {
	if ref == nil || *ref == "" {
		return httpclient.FormatISO8601(time.Now())
	}
	return *ref
}

// takedownOf returns the reference of the takedown of one of did's records or
// blobs (see models.Takedown), or nil if there is none.
func (s *Server) takedownOf(ctx context.Context, did, subject string) (*string, error) {
	var refs []string
	if err := s.db.Raw(ctx, "SELECT ref FROM takedowns WHERE did = ? AND subject = ?", nil, did, subject).Scan(&refs).Error; err != nil {
		return nil, fmt.Errorf("looking up a takedown: %w", err)
	}
	if len(refs) == 0 {
		return nil, nil
	}
	return &refs[0], nil
}

// parseRecordURI returns whose record uri names, and its path in the repo.
func parseRecordURI(raw string) (did, path string, err error) {
	uri, err := atmos.ParseATURI(raw)
	if err != nil {
		return "", "", xrpc.ErrInvalidRequest("Invalid at-uri")
	}
	did = uri.Authority().String()
	if !strings.HasPrefix(did, "did:") {
		return "", "", xrpc.ErrInvalidRequest(fmt.Sprintf("AtUri %q does not have a DID hostname", raw))
	}
	return did, strings.TrimPrefix(strings.TrimPrefix(raw, "at://"+did), "/"), nil
}

// recordCid returns the CID of a public record, or "" if it isn't here. The records of a
// deleted account can still be stored for hours.
func (s *Server) recordCid(ctx context.Context, did, path string) (string, error) {
	collection, rkey, _ := strings.Cut(path, "/")
	cid, err := readRepo(ctx, s, did, func() (cid string, err error) {
		err = s.db.Raw(ctx, "SELECT cid FROM records WHERE did = ? AND nsid = ? AND rkey = ? AND EXISTS (SELECT 1 FROM repos WHERE did = ?)", nil, did, collection, rkey, did).Scan(&cid).Error
		return cid, err
	})
	if err != nil {
		return "", fmt.Errorf("looking up a record: %w", err)
	}
	return cid, nil
}

// hasBlob returns whether an account that is here has a blob.
func (s *Server) hasBlob(ctx context.Context, did string, c cidutil.Key) (bool, error) {
	var n int64
	if err := s.db.Raw(ctx, "SELECT COUNT(*) FROM blobs WHERE did = ? AND cid = ? AND EXISTS (SELECT 1 FROM repos WHERE did = ?)", nil, did, c.Bytes(), did).Scan(&n).Error; err != nil {
		return false, fmt.Errorf("looking up a blob: %w", err)
	}
	return n > 0, nil
}

// setRecordTakedown hides a record, or shows it again.
func (s *Server) setRecordTakedown(ctx context.Context, did, path string, status adminStatus) error {
	unlock, err := s.lockRepo(ctx, did)
	if err != nil {
		return err
	}
	defer unlock()
	if !status.Applied {
		return s.dropTakedown(ctx, did, path)
	}
	if cid, err := s.recordCid(ctx, did, path); err != nil || cid == "" {
		return err
	}
	_, err = s.storeTakedown(ctx, did, path, status.Ref, "")
	return err
}

// setBlobTakedown hides a blob, or shows it again. A file on S3 is moved, since
// getBlob can redirect to a public address (COCOON_S3_CDN_URL), where anyone
// who knows it could go on reading the file. A CDN may have kept a copy; only
// its operator can purge that.
//
// If S3 fails the blob stays hidden here and the request fails. The next one
// finishes the move.
func (s *Server) setBlobTakedown(ctx context.Context, did string, c cidutil.Key, status adminStatus) error {
	ctx = context.WithoutCancel(ctx)
	unlock := s.lockRepoWrite(did)
	defer unlock()

	onS3 := s.s3Config != nil && s.s3Config.BlobstoreEnabled
	here, err := s.hasBlob(ctx, did, c)
	if err != nil {
		return err
	}
	if status.Applied {
		if !here {
			return nil
		}
		stored, err := s.storeTakedown(ctx, did, c.String(), status.Ref, "takendown/"+rand.Text())
		if err != nil || !onS3 {
			return err
		}
		return s.moveS3Blob(ctx, s3BlobKey(did, c), stored.S3Key)
	}

	var stored models.Takedown
	if err := s.db.Raw(ctx, "SELECT * FROM takedowns WHERE did = ? AND subject = ?", nil, did, c.String()).Scan(&stored).Error; err != nil || stored.Did == "" {
		return err
	}
	if onS3 && stored.S3Key != "" {
		if here {
			err = s.moveS3Blob(ctx, stored.S3Key, s3BlobKey(did, c))
		} else {
			// Its last record was deleted in the meantime, and so is it.
			s.deleteS3Objects(ctx, did, []string{stored.S3Key})
		}
		if err != nil {
			return err
		}
	}
	return s.dropTakedown(ctx, did, c.String())
}

// storeTakedown returns the takedown as it is stored. One that is already there
// gets the new reference and keeps its S3 key.
func (s *Server) storeTakedown(ctx context.Context, did, subject string, ref *string, s3Key string) (*models.Takedown, error) {
	row := models.Takedown{Did: did, Subject: subject, Ref: takedownRef(ref), CreatedAt: time.Now(), S3Key: s3Key}
	if err := s.db.Create(ctx, &row, []clause.Expression{clause.OnConflict{
		Columns: []clause.Column{{Name: "did"}, {Name: "subject"}}, DoUpdates: clause.AssignmentColumns([]string{"ref"}),
	}}).Error; err != nil {
		return nil, fmt.Errorf("storing a takedown: %w", err)
	}
	if err := s.db.Raw(ctx, "SELECT * FROM takedowns WHERE did = ? AND subject = ?", nil, did, subject).Scan(&row).Error; err != nil {
		return nil, fmt.Errorf("storing a takedown: %w", err)
	}
	return &row, nil
}

func (s *Server) dropTakedown(ctx context.Context, did, subject string) error {
	if err := s.db.Exec(ctx, "DELETE FROM takedowns WHERE did = ? AND subject = ?", nil, did, subject).Error; err != nil {
		return fmt.Errorf("lifting a takedown: %w", err)
	}
	return nil
}
