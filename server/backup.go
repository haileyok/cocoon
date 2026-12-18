package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/haileyok/cocoon/metrics"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"
)

// Keep the snapshot seekable for S3 retries. A slow backup can span multiple
// hourly ticks as long as the SDK keeps reading it.
type backupBody struct {
	io.ReadSeeker
	idle *time.Timer
}

func (b *backupBody) Read(p []byte) (int, error) {
	n, err := b.ReadSeeker.Read(p)
	if n > 0 {
		b.idle.Reset(time.Hour)
	}
	return n, err
}

// S3 takes at most 5 GB in one PUT, and a larger object in at most 10,000 parts.
// Variables for tests.
var (
	backupMaxPut  int64 = 5_000_000_000
	backupMinPart int64 = 64 << 20
)

func backupPartSize(size int64) int64 {
	if size <= 10_000*backupMinPart {
		return backupMinPart
	}
	const mib = 1 << 20
	return (size/10_000/mib + 1) * mib
}

func (s *Server) doBackup(ctx context.Context) {
	logger := s.logger.With("name", "doBackup")

	if ctx.Err() != nil {
		return
	}

	start := time.Now()
	logger.Info("beginning backup to s3...")
	key, size, err := s.backup(ctx, logger)
	if ctx.Err() != nil && err != nil {
		logger.Info("backup cancelled")
		return
	}
	if err != nil {
		metrics.BackupFailures.WithLabelValues().Inc()
		last, since := "never", "never"
		if t, ok := lastBackup(); ok {
			last, since = t.Format(time.RFC3339), time.Since(t).Round(time.Minute).String()
		}
		logger.Error("backup failed", "error", err, "last_backup", last, "since_last_backup", since)
		return
	}
	now := time.Now()
	metrics.BackupLastSuccess.WithLabelValues().Set(float64(now.Unix()))
	logger.Info("finished uploading backup to s3", "key", key, "bytes", size, "duration", now.Sub(start).Seconds())

	if err := os.WriteFile(lastBackupFile, []byte(now.Format(time.RFC3339Nano)), 0644); err != nil {
		logger.Error("error recording backup completion", "error", err)
	}
}

const lastBackupFile = "last-backup.txt"

func lastBackup() (time.Time, bool) {
	stamp, err := os.ReadFile(lastBackupFile)
	if err != nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, string(stamp))
	return t, err == nil
}

func (s *Server) backup(ctx context.Context, logger *slog.Logger) (key string, size int64, err error) {
	removeBackupLeftovers(logger)

	// VACUUM INTO accepts an empty file. Keep the private, seekable handle
	// for S3 signing and retries instead of loading the database into memory.
	file, remove, err := createBackupSnapshot()
	if err != nil {
		return "", 0, fmt.Errorf("creating temporary file: %w", err)
	}
	defer func() {
		if err := remove(); err != nil {
			logger.Error("error removing temporary backup", "error", err)
		}
	}()
	closeFile := sync.OnceFunc(func() {
		if err := file.Close(); err != nil {
			logger.Error("error closing temporary backup", "error", err)
		}
	})
	defer closeFile()

	// The snapshot reads the tables in the order of their keys, so nearly each page
	// is somewhere else on the disk. Most of the file is cached here: see
	// preloadBefore. No rush for the rest: requests come first.
	s.preload(ctx, logger, false, nil)

	// Report snapshot errors here so GORM doesn't log shutdown as a SQL error.
	snapshot := s.db.Client().Session(&gorm.Session{Context: ctx, Logger: gormlogger.Discard})
	if err := snapshot.Exec("VACUUM INTO ?", file.Name()).Error; err != nil {
		return "", 0, fmt.Errorf("creating SQLite snapshot: %w", err)
	}
	if ctx.Err() != nil {
		return "", 0, ctx.Err()
	}
	info, err := file.Stat()
	if err != nil {
		return "", 0, err
	}

	logger.Info("sending to s3...")
	svc, err := s.s3Client(ctx)
	if err != nil {
		return "", 0, fmt.Errorf("creating s3 client: %w", err)
	}

	uploadCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	idle := time.AfterFunc(time.Hour, cancel)
	defer idle.Stop()
	// The SDK also reads the whole file to hash it before sending the request.
	stopClose := context.AfterFunc(uploadCtx, closeFile)
	defer stopClose()
	key = "cocoon-backup-" + time.Now().Format("2006-01-02_15-04-05") + ".db"
	if err := s.uploadBackup(uploadCtx, svc, logger, key, file, info.Size(), idle); err != nil {
		if ctx.Err() == nil && uploadCtx.Err() != nil {
			return "", 0, errors.New("the upload made no progress for an hour")
		}
		return "", 0, fmt.Errorf("uploading to s3: %w", err)
	}
	return key, info.Size(), nil
}

// uploadBackup stores the file as one object, whatever its size is.
func (s *Server) uploadBackup(ctx context.Context, svc *s3.Client, logger *slog.Logger, key string, file io.ReaderAt, size int64, idle *time.Timer) error {
	bucket := aws.String(s.s3Config.Bucket)
	body := func(start, n int64) io.ReadSeeker {
		return &backupBody{ReadSeeker: io.NewSectionReader(file, start, n), idle: idle}
	}
	if size <= backupMaxPut {
		_, err := svc.PutObject(ctx, &s3.PutObjectInput{Bucket: bucket, Key: &key, Body: body(0, size)}, s3PutObjectOptions)
		return err
	}

	upload, err := svc.CreateMultipartUpload(ctx, &s3.CreateMultipartUploadInput{Bucket: bucket, Key: &key})
	if err != nil {
		return err
	}
	done := false
	defer func() {
		if done {
			return
		}
		// Nobody sees the parts in a list of the bucket, but they cost as much
		// as any object. Remove them also when the server is stopping.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if _, err := svc.AbortMultipartUpload(ctx, &s3.AbortMultipartUploadInput{Bucket: bucket, Key: &key, UploadId: upload.UploadId}); err != nil {
			logger.Warn("the parts of an unfinished backup stay in the bucket", "key", key, "upload_id", aws.ToString(upload.UploadId), "error", err)
		}
	}()
	// All but the last have the same size, as some services want it.
	partSize := backupPartSize(size)
	var parts []types.CompletedPart
	for start := int64(0); start < size; start += partSize {
		n := aws.Int32(int32(len(parts) + 1))
		part, err := svc.UploadPart(ctx, &s3.UploadPartInput{
			Bucket: bucket, Key: &key, UploadId: upload.UploadId, PartNumber: n,
			Body: body(start, min(partSize, size-start)),
		}, s3PutObjectOptions)
		if err != nil {
			return fmt.Errorf("part %d: %w", *n, err)
		}
		parts = append(parts, types.CompletedPart{PartNumber: n, ETag: part.ETag})
	}
	if _, err := svc.CompleteMultipartUpload(ctx, &s3.CompleteMultipartUploadInput{
		Bucket: bucket, Key: &key, UploadId: upload.UploadId,
		MultipartUpload: &types.CompletedMultipartUpload{Parts: parts},
	}); err != nil {
		return err
	}
	done = true
	return nil
}

// createBackupSnapshot makes an empty file, in a directory that is locked for as
// long as this process needs it. The lock isn't on the file, because SQLite has
// its own locks there.
func createBackupSnapshot() (file *os.File, remove func() error, err error) {
	for range 10 {
		dir, err := os.MkdirTemp("", "cocoon-backup-*")
		if err != nil {
			return nil, nil, err
		}
		lock, err := lockBackupDir(dir)
		if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.EWOULDBLOCK) {
			continue // another server took it for a leftover before it was locked
		}
		// Not every file system has locks. A leftover stays there then.
		remove := func() error {
			if lock != nil {
				defer lock.Close()
			}
			return os.RemoveAll(dir)
		}
		file, err := os.OpenFile(filepath.Join(dir, "snapshot.db"), os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			_ = remove()
			if errors.Is(err, fs.ErrNotExist) {
				continue // likewise
			}
			return nil, nil, err
		}
		return file, remove, nil
	}
	return nil, nil, errors.New("another server removes each temporary directory")
}

func lockBackupDir(dir string) (*os.File, error) {
	f, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

var (
	backupDirName = regexp.MustCompile(`^cocoon-backup-\d+$`)
	// Earlier versions wrote the snapshot straight into the temporary directory.
	oldBackupName = regexp.MustCompile(`^cocoon-backup-\d+\.db(-journal)?$`)
)

// removeBackupLeftovers removes the snapshots of processes that were killed. Each
// is as large as the database, so a server that is killed for too little memory
// in every backup would soon have no disk space left either.
func removeBackupLeftovers(logger *slog.Logger) {
	tmp := os.TempDir()
	entries, err := os.ReadDir(tmp)
	if err != nil {
		logger.Warn("error looking for leftovers of killed backups", "error", err)
	}
	for _, e := range entries {
		path := filepath.Join(tmp, e.Name())
		switch {
		case e.IsDir() && backupDirName.MatchString(e.Name()):
			lock, err := lockBackupDir(path)
			if err != nil {
				continue // in use
			}
			err = os.RemoveAll(path)
			lock.Close()
			logBackupLeftover(logger, path, err)
		case e.Type().IsRegular() && oldBackupName.MatchString(e.Name()):
			// Nothing says whether it is in use. If it is, after a day, then for
			// the upload, which reads on from the open file.
			if info, err := e.Info(); err != nil || time.Since(info.ModTime()) < 24*time.Hour {
				continue
			}
			logBackupLeftover(logger, path, os.Remove(path))
		}
	}
}

func logBackupLeftover(logger *slog.Logger, path string, err error) {
	if err != nil {
		logger.Warn("error removing the leftover of a killed backup", "path", path, "error", err)
		return
	}
	logger.Info("removed the leftover of a killed backup", "path", path)
}

func (s *Server) backupRoutine(ctx context.Context) {
	logger := s.logger.With("name", "backupRoutine")

	if s.s3Config == nil || !s.s3Config.BackupsEnabled {
		return
	}

	if s.dbType == "postgres" {
		logger.Info("skipping S3 backup - PostgreSQL backups should be handled externally (pg_dump, managed database backups, etc.)")
		return
	}

	// From here on somebody expects backups, so from here on there is a metric.
	last, known := lastBackup()
	if known {
		metrics.BackupLastSuccess.WithLabelValues().Set(float64(last.Unix()))
	} else {
		metrics.BackupLastSuccess.WithLabelValues().Set(0)
	}
	metrics.BackupFailures.WithLabelValues()

	if s.s3Config.Region == "" {
		logger.Error("no s3 region configured but backups are enabled. backups will not run.")
		return
	}

	if s.s3Config.Bucket == "" {
		logger.Error("no s3 bucket configured but backups are enabled. backups will not run.")
		return
	}

	if s.s3Config.AccessKey == "" {
		logger.Error("no s3 access key configured but backups are enabled. backups will not run.")
		return
	}

	if s.s3Config.SecretKey == "" {
		logger.Error("no s3 secret key configured but backups are enabled. backups will not run.")
		return
	}

	next := time.Now()
	if known && time.Since(last) <= backupInterval {
		next = next.Add(backupInterval)
	}
	for {
		if time.Until(next) > 0 {
			s.preloadBefore(ctx, logger, next)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(next)):
		}
		start := time.Now()
		s.doBackup(ctx)
		took := time.Since(start)
		next = start.Add(max(backupInterval, 2*took))
		if 2*took > backupInterval && ctx.Err() == nil {
			logger.Info("the backup took long, so the next one waits as long", "took", took.Round(time.Second).String(), "next_backup", next.UTC().Format(time.RFC3339))
		}
	}
}

// backupInterval is the time from the start of one backup to that of the next.
// It gets longer if the backup, failed or not, took more than half of it, so that
// there is a break as long as that. While SQLite copies the database, the WAL can't
// start over, and grows by everything that is written.
const backupInterval = time.Hour
