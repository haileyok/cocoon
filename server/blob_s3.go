package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/aws/aws-sdk-go/aws"
	"github.com/aws/aws-sdk-go/aws/awserr"
	"github.com/aws/aws-sdk-go/aws/credentials"
	"github.com/aws/aws-sdk-go/aws/session"
	"github.com/aws/aws-sdk-go/service/s3"
	"github.com/ipfs/go-cid"
	"gorm.io/gorm"
)

// s3Client builds an S3 client from the server's S3 config.
func (s *Server) s3Client() (*s3.S3, error) {
	config := &aws.Config{
		Region:      aws.String(s.s3Config.Region),
		Credentials: credentials.NewStaticCredentials(s.s3Config.AccessKey, s.s3Config.SecretKey, ""),
	}
	if s.s3Config.Endpoint != "" {
		config.Endpoint = aws.String(s.s3Config.Endpoint)
		config.S3ForcePathStyle = aws.Bool(true)
	}
	sess, err := session.NewSession(config)
	if err != nil {
		return nil, err
	}
	return s3.New(sess), nil
}

func s3BlobKey(did string, c cid.Cid) string {
	return fmt.Sprintf("blobs/%s/%s", did, c.String())
}

// Both public and Space writes call this after checking the last reference.
// Report whether the outer transaction should queue an S3 delete on commit.
func deleteUnreferencedBlob(tx *gorm.DB, did string, c cid.Cid) (bool, error) {
	if err := tx.Exec("DELETE FROM blob_parts WHERE blob_id IN (SELECT id FROM blobs WHERE did = ? AND cid = ? AND ref_count <= 0)", did, c.Bytes()).Error; err != nil {
		return false, err
	}
	var stores []string
	if err := tx.Raw("DELETE FROM blobs WHERE did = ? AND cid = ? AND ref_count <= 0 RETURNING COALESCE(storage, '')", did, c.Bytes()).Scan(&stores).Error; err != nil {
		return false, err
	}
	if !slices.Contains(stores, "s3") {
		return false, nil
	}
	// Repeated uploads share a key. A legacy count can keep one row even
	// when the others were removed.
	var retained bool
	if err := tx.Raw("SELECT EXISTS (SELECT 1 FROM blobs WHERE did = ? AND cid = ? AND storage = 's3')", did, c.Bytes()).Scan(&retained).Error; err != nil {
		return false, err
	}
	return !retained, nil
}

// As in the reference PDS, record writes queue cleanup after commit, whereas
// account destruction waits for the delete attempt. Neither retries later.
func (s *Server) queueS3Deletes(did string, cids []cid.Cid) {
	if len(cids) == 0 || s.s3Config == nil || !s.s3Config.BlobstoreEnabled {
		return
	}
	job := s.reserveSpaceJob()
	if job == nil {
		return
	}
	// Match the reference background queue's concurrency for S3 requests.
	s.s3DeleteOnce.Do(func() { s.s3DeleteSlots = make(chan struct{}, 5) })
	go func() {
		defer job.release()
		// Shutdown can cancel the wait, but only S3 requests have a deadline.
		ctx := job.jobs.parent
		select {
		case s.s3DeleteSlots <- struct{}{}:
			defer func() { <-s.s3DeleteSlots }()
		case <-ctx.Done():
			s.logger.Error("waiting to delete S3 blobs", "did", did, "err", ctx.Err())
			return
		}
		s.deleteS3Blobs(ctx, did, cids)
	}()
}

func (s *Server) deleteS3Blobs(ctx context.Context, did string, cids []cid.Cid) {
	logger := s.logger.With("did", did)
	svc, err := s.s3Client()
	if err != nil {
		logger.Error("creating S3 client for blob deletion", "err", err)
		return
	}
	for batch := range slices.Chunk(cids, 500) {
		objects := make([]*s3.ObjectIdentifier, len(batch))
		for i, c := range batch {
			objects[i] = &s3.ObjectIdentifier{Key: aws.String(s3BlobKey(did, c))}
		}
		batchCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		out, err := svc.DeleteObjectsWithContext(batchCtx, &s3.DeleteObjectsInput{
			Bucket: aws.String(s.s3Config.Bucket),
			Delete: &s3.Delete{Objects: objects, Quiet: aws.Bool(true)},
		})
		cancel()
		if err != nil {
			logger.Error("deleting S3 blobs", "count", len(batch), "err", err)
			if ctx.Err() != nil {
				return
			}
			continue
		}
		// A successful request can still report failures for individual keys.
		for _, failure := range out.Errors {
			logger.Error("deleting S3 blob", "key", aws.StringValue(failure.Key), "code", aws.StringValue(failure.Code))
		}
	}
}

func isS3NoSuchKey(err error) bool {
	var aerr awserr.Error
	return errors.As(err, &aerr) && aerr.Code() == s3.ErrCodeNoSuchKey
}

// getS3Blob opens a blob stored in S3. Blobs are normally stored at
// blobs/{did}/{cid}, but some were stored as a file inside a directory named
// by the cid (blobs/{did}/{cid}/{name}), so if the flat key doesn't exist we
// fall back to the first object under that prefix. The caller must close the
// returned body. A missing blob yields a NoSuchKey error (see isS3NoSuchKey).
func (s *Server) getS3Blob(ctx context.Context, did string, c cid.Cid) (io.ReadCloser, error) {
	svc, err := s.s3Client()
	if err != nil {
		return nil, err
	}

	key := s3BlobKey(did, c)
	out, err := svc.GetObjectWithContext(ctx, &s3.GetObjectInput{Bucket: aws.String(s.s3Config.Bucket), Key: aws.String(key)})
	if err == nil {
		return out.Body, nil
	}
	if !isS3NoSuchKey(err) {
		return nil, err
	}

	list, lerr := svc.ListObjectsV2WithContext(ctx, &s3.ListObjectsV2Input{
		Bucket:  aws.String(s.s3Config.Bucket),
		Prefix:  aws.String(key + "/"),
		MaxKeys: aws.Int64(1),
	})
	if lerr != nil || len(list.Contents) == 0 || list.Contents[0].Key == nil {
		// report the original miss, not the listing outcome
		return nil, err
	}

	out, err = svc.GetObjectWithContext(ctx, &s3.GetObjectInput{Bucket: aws.String(s.s3Config.Bucket), Key: list.Contents[0].Key})
	if err != nil {
		return nil, err
	}
	return out.Body, nil
}
