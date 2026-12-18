package server

import (
	"context"
	"crypto/md5"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/outbound"
	"gorm.io/gorm"
)

// s3Client returns a cached S3 client built from standard AWS environment and
// profile config overlaid with the server's explicit S3 settings. Reusing one
// client avoids re-reading AWS config/CA bundles and leaking HTTP transports
// across requests.
func (s *Server) s3Client(ctx context.Context) (*s3.Client, error) {
	want := *s.s3Config
	s.s3ClientMu.Lock()
	defer s.s3ClientMu.Unlock()
	if s.s3CachedClient != nil && s.s3CachedConfig == want {
		return s.s3CachedClient, nil
	}

	loadOpts := []func(*awsconfig.LoadOptions) error{
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(want.AccessKey, want.SecretKey, "")),
		awsconfig.WithRequestChecksumCalculation(aws.RequestChecksumCalculationWhenRequired),
		awsconfig.WithResponseChecksumValidation(aws.ResponseChecksumValidationWhenRequired),
	}
	if want.Region != "" {
		loadOpts = append(loadOpts, awsconfig.WithRegion(want.Region))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, loadOpts...)
	var missingProfile awsconfig.SharedConfigProfileNotExistError
	if errors.As(err, &missingProfile) {
		// SDK v1 did not fail on a missing AWS_PROFILE when explicit settings
		// were provided without AWS_SDK_LOAD_CONFIG=1; fall back to env config.
		cfg, err = loadS3EnvConfig(want)
	}
	if err != nil {
		return nil, err
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = http.DefaultClient
	}
	// The SDK retries above its HTTP client, so every attempt is counted.
	// Every S3 host is derived from configuration (endpoint, region, bucket).
	cfg.HTTPClient = outbound.WrapDoer(cfg.HTTPClient, outbound.ServiceS3, outbound.TrustAllHosts())
	if cfg.RetryMaxAttempts == 0 {
		// Match SDK v1's default budget (1 initial attempt + 3 retries).
		cfg.RetryMaxAttempts = 4
	}
	client := s3.NewFromConfig(cfg, func(o *s3.Options) {
		if want.Endpoint != "" {
			endpoint := want.Endpoint
			if !strings.Contains(endpoint, "://") {
				endpoint = "https://" + endpoint
			}
			o.BaseEndpoint = aws.String(endpoint)
			o.UsePathStyle = true
			// SDK v2 rejects custom endpoints combined with inherited AWS
			// FIPS or dual-stack flags; scope those flags to AWS endpoints.
			o.EndpointOptions.UseFIPSEndpoint = aws.FIPSEndpointStateDisabled
			o.EndpointOptions.UseDualStackEndpoint = aws.DualStackEndpointStateDisabled
		} else {
			// Match SDK v1, which did not read AWS_ENDPOINT_URL or
			// AWS_ENDPOINT_URL_S3 to redirect requests away from AWS.
			o.BaseEndpoint = nil
		}
	})
	s.s3CachedClient = client
	s.s3CachedConfig = want
	return client, nil
}

func loadS3EnvConfig(want S3Config) (aws.Config, error) {
	envCfg, err := awsconfig.NewEnvConfig()
	if err != nil {
		return aws.Config{}, err
	}
	region := want.Region
	if region == "" {
		region = envCfg.Region
	}
	cfg := aws.Config{
		Region:                     region,
		Credentials:                credentials.NewStaticCredentialsProvider(want.AccessKey, want.SecretKey, ""),
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
		RetryMaxAttempts:           envCfg.RetryMaxAttempts,
		RetryMode:                  envCfg.RetryMode,
		ConfigSources:              []any{envCfg},
	}
	if envCfg.CustomCABundle != "" {
		pemBytes, err := os.ReadFile(envCfg.CustomCABundle)
		if err != nil {
			return aws.Config{}, fmt.Errorf("reading AWS_CA_BUNDLE: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return aws.Config{}, fmt.Errorf("invalid PEM in AWS_CA_BUNDLE")
		}
		cfg.HTTPClient = awshttp.NewBuildableClient().WithTransportOptions(func(tr *http.Transport) {
			if tr.TLSClientConfig == nil {
				tr.TLSClientConfig = &tls.Config{}
			}
			tr.TLSClientConfig.RootCAs = pool
		})
	}
	return cfg, nil
}

// s3DeleteOptions replaces SDK v2's default CRC32 checksum on DeleteObjects
// with Content-MD5, matching SDK v1 so S3-compatible providers that require
// Content-MD5 or reject x-amz-checksum-crc32 accept batch deletes.
func s3DeleteOptions(o *s3.Options) {
	o.APIOptions = append(o.APIOptions, func(stack *middleware.Stack) error {
		stack.Initialize.Remove("AWSChecksum:SetupInputContext")
		stack.Build.Remove("AWSChecksum:RequestMetricsTracking")
		stack.Finalize.Remove("AWSChecksum:ComputeInputPayloadChecksum")
		stack.Finalize.Remove("addInputChecksumTrailer")
		return smithyhttp.AddContentChecksumMiddleware(stack)
	})
}

// s3BodyHashMiddleware sets Content-MD5 and the SigV4 SHA-256 payload hash before
// retries, matching SDK v1's computeBodyHashes. Unless they are known, it computes them
// in a single pass over a seekable stream.
type s3BodyHashMiddleware struct{ md5, sha256 []byte }

func (*s3BodyHashMiddleware) ID() string { return "CocoonS3BodyHash" }

func (m *s3BodyHashMiddleware) HandleBuild(
	ctx context.Context, in middleware.BuildInput, next middleware.BuildHandler,
) (middleware.BuildOutput, middleware.Metadata, error) {
	req, ok := in.Request.(*smithyhttp.Request)
	if !ok {
		return middleware.BuildOutput{}, middleware.Metadata{}, fmt.Errorf("unknown request type %T", in.Request)
	}
	if stream := req.GetStream(); stream != nil {
		if !req.IsStreamSeekable() {
			return middleware.BuildOutput{}, middleware.Metadata{}, fmt.Errorf("unseekable stream is not supported for computing body hashes")
		}
		md5Sum, shaSum := m.md5, m.sha256
		if md5Sum == nil || shaSum == nil {
			md5Hash, shaHash := md5.New(), sha256.New()
			if _, err := io.Copy(io.MultiWriter(md5Hash, shaHash), stream); err != nil {
				return middleware.BuildOutput{}, middleware.Metadata{}, fmt.Errorf("computing body hashes: %w", err)
			}
			if err := req.RewindStream(); err != nil {
				return middleware.BuildOutput{}, middleware.Metadata{}, fmt.Errorf("rewinding stream after computing body hashes: %w", err)
			}
			md5Sum, shaSum = md5Hash.Sum(nil), shaHash.Sum(nil)
		}
		if req.Header.Get("Content-Md5") == "" {
			req.Header.Set("Content-Md5", base64.StdEncoding.EncodeToString(md5Sum))
		}
		if v4.GetPayloadHash(ctx) == "" {
			ctx = v4.SetPayloadHash(ctx, hex.EncodeToString(shaSum))
		}
	}
	return next.HandleBuild(ctx, in)
}

// s3PutObjectOptions restores SDK v1's single-pass Content-MD5 and signed
// SHA-256 payload hashing over both HTTP and HTTPS without aws-chunked
// encoding or optional CRC32 headers.
func s3PutObjectOptions(o *s3.Options) { s3PutHashed(nil, nil)(o) }

// s3PutHashed is s3PutObjectOptions for a body whose hashes are known: it is only read
// to be sent. S3 refuses a body that has others.
func s3PutHashed(md5, sha256 []byte) func(*s3.Options) {
	return func(o *s3.Options) {
		o.APIOptions = append(o.APIOptions,
			func(stack *middleware.Stack) error {
				if err := stack.Build.Add(&s3BodyHashMiddleware{md5: md5, sha256: sha256}, middleware.Before); err != nil {
					return err
				}
				m := &v4.ComputePayloadSHA256{}
				_, err := stack.Finalize.Swap(m.ID(), m)
				return err
			},
		)
	}
}

func s3BlobKey(did string, c cidutil.Key) string {
	return fmt.Sprintf("blobs/%s/%s", did, c.String())
}

// Both public and Space writes call this after checking the last reference.
// Report whether the outer transaction should queue an S3 delete on commit.
func deleteUnreferencedBlob(tx *gorm.DB, did string, c cidutil.Key) (bool, error) {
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

// s3PendingDeletes holds the keys of queued S3 deletes. A delete that lands
// after the same file is uploaded again would remove the new upload, so
// uploadBlob refuses a key until its delete has finished.
type s3PendingDeletes struct {
	mu   sync.Mutex
	keys map[string]int
}

func (p *s3PendingDeletes) add(did string, cids []cidutil.Key, n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.keys == nil {
		p.keys = make(map[string]int)
	}
	for _, c := range cids {
		key := s3BlobKey(did, c)
		if p.keys[key] += n; p.keys[key] <= 0 {
			delete(p.keys, key)
		}
	}
}

func (p *s3PendingDeletes) has(did string, c cidutil.Key) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.keys[s3BlobKey(did, c)] > 0
}

// s3DeleteSettle is how long a key stays refused after a delete request got
// no answer from S3, which may still apply it.
var s3DeleteSettle = 30 * time.Second

// As in the reference PDS, record writes queue cleanup after commit, whereas
// account destruction waits for the delete attempt. Neither retries later.
//
// The caller holds the account write lock, as uploadBlob does when it checks
// for a pending delete, so an upload can't slip in before the keys are marked.
func (s *Server) queueS3Deletes(did string, cids []cidutil.Key) {
	if len(cids) == 0 || s.s3Config == nil || !s.s3Config.BlobstoreEnabled {
		return
	}
	job := s.reserveSpaceJob()
	if job == nil {
		return
	}
	s.s3Pending.add(did, cids, 1)
	// Match the reference background queue's concurrency for S3 requests.
	s.s3DeleteOnce.Do(func() { s.s3DeleteSlots = make(chan struct{}, 5) })
	go func() {
		defer job.release()
		answered := true
		defer func() {
			if answered {
				s.s3Pending.add(did, cids, -1)
				return
			}
			time.AfterFunc(s3DeleteSettle, func() { s.s3Pending.add(did, cids, -1) })
		}()
		// Shutdown can cancel the wait, but only S3 requests have a deadline.
		ctx := job.jobs.parent
		select {
		case s.s3DeleteSlots <- struct{}{}:
			defer func() { <-s.s3DeleteSlots }()
		case <-ctx.Done():
			s.logger.Error("waiting to delete S3 blobs", "did", did, "error", ctx.Err())
			return
		}
		answered = s.deleteS3Blobs(ctx, did, cids)
	}()
}

// deleteS3Blobs reports whether S3 answered every request, even with an
// error. A request that got no answer may still be applied.
func (s *Server) deleteS3Blobs(ctx context.Context, did string, cids []cidutil.Key) bool {
	keys := make([]string, len(cids))
	for i, c := range cids {
		keys[i] = s3BlobKey(did, c)
	}
	return s.deleteS3Objects(ctx, did, keys)
}

func (s *Server) deleteS3Objects(ctx context.Context, did string, keys []string) bool {
	logger := s.logger.With("did", did)
	svc, err := s.s3Client(ctx)
	if err != nil {
		logger.Error("creating S3 client for blob deletion", "error", err)
		return true
	}
	answered := true
	for batch := range slices.Chunk(keys, 500) {
		objects := make([]types.ObjectIdentifier, len(batch))
		for i, key := range batch {
			objects[i] = types.ObjectIdentifier{Key: aws.String(key)}
		}
		batchCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		out, err := svc.DeleteObjects(batchCtx, &s3.DeleteObjectsInput{
			Bucket: aws.String(s.s3Config.Bucket),
			Delete: &types.Delete{Objects: objects, Quiet: aws.Bool(true)},
		}, s3DeleteOptions)
		cancel()
		if err != nil {
			logger.Error("deleting S3 blobs", "count", len(batch), "error", err)
			var respErr *smithyhttp.ResponseError
			if !errors.As(err, &respErr) || respErr.Response == nil || respErr.HTTPStatusCode() == 0 {
				answered = false
			}
			if ctx.Err() != nil {
				return answered
			}
			continue
		}
		// A successful request can still report failures for individual keys.
		for _, failure := range out.Errors {
			logger.Error("deleting S3 blob", "key", aws.ToString(failure.Key), "code", aws.ToString(failure.Code))
		}
	}
	return answered
}

func isS3NoSuchKey(err error) bool {
	var noSuchKey *types.NoSuchKey
	if errors.As(err, &noSuchKey) {
		return true
	}
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode() == "NoSuchKey"
}

// getS3Blob opens a blob stored in S3. Blobs are normally stored at
// blobs/{did}/{cid}, but some were stored as a file inside a directory named
// by the cid (blobs/{did}/{cid}/{name}), so if the flat key doesn't exist we
// fall back to the first object under that prefix. The caller must close the
// returned body. A missing blob yields a NoSuchKey error (see isS3NoSuchKey).
func (s *Server) getS3Blob(ctx context.Context, did string, c cidutil.Key) (io.ReadCloser, error) {
	return s.getS3Object(ctx, s3BlobKey(did, c))
}

func (s *Server) getS3Object(ctx context.Context, key string) (io.ReadCloser, error) {
	svc, err := s.s3Client(ctx)
	if err != nil {
		return nil, err
	}

	out, err := svc.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(s.s3Config.Bucket), Key: aws.String(key)})
	if err == nil {
		return out.Body, nil
	}
	if !isS3NoSuchKey(err) {
		return nil, err
	}

	nested, lerr := s.nestedS3Key(ctx, svc, key)
	if lerr != nil || nested == nil {
		// report the original miss, not the listing outcome
		return nil, err
	}

	out, err = svc.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(s.s3Config.Bucket), Key: nested})
	if err != nil {
		return nil, err
	}
	return out.Body, nil
}

// nestedS3Key finds a blob that is a file inside the directory key, or nil.
func (s *Server) nestedS3Key(ctx context.Context, svc *s3.Client, key string) (*string, error) {
	list, err := svc.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
		Bucket:  aws.String(s.s3Config.Bucket),
		Prefix:  aws.String(key + "/"),
		MaxKeys: aws.Int32(1),
	})
	if err != nil || len(list.Contents) == 0 {
		return nil, err
	}
	return list.Contents[0].Key, nil
}

// moveS3Blob renames a blob's file. It is no error if there is none: it may
// have been moved already.
func (s *Server) moveS3Blob(ctx context.Context, from, to string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	svc, err := s.s3Client(ctx)
	if err != nil {
		return err
	}
	bucket := s.s3Config.Bucket
	move := func(from string) error {
		source := (&url.URL{Path: bucket + "/" + from}).EscapedPath()
		if _, err := svc.CopyObject(ctx, &s3.CopyObjectInput{Bucket: &bucket, CopySource: &source, Key: &to}); err != nil {
			return err
		}
		_, err := svc.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &bucket, Key: &from})
		return err
	}
	err = move(from)
	if isS3NoSuchKey(err) {
		var nested *string
		if nested, err = s.nestedS3Key(ctx, svc, from); err == nil && nested != nil {
			err = move(*nested)
		}
	}
	if err != nil {
		return fmt.Errorf("moving a blob on S3: %w", err)
	}
	return nil
}
