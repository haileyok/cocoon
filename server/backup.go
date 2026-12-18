package server

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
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

func (s *Server) doBackup(ctx context.Context) {
	logger := s.logger.With("name", "doBackup")

	if ctx.Err() != nil {
		return
	}

	start := time.Now()
	logger.Info("beginning backup to s3...")

	// VACUUM INTO accepts an empty file. Keep the private, seekable handle
	// for S3 signing and retries instead of loading the database into memory.
	file, err := os.CreateTemp("", "cocoon-backup-*.db")
	if err != nil {
		logger.Error("error creating tmp backup file", "error", err)
		return
	}
	defer func() {
		if err := os.Remove(file.Name()); err != nil {
			logger.Error("error removing temporary backup", "error", err)
		}
	}()
	closeFile := sync.OnceFunc(func() {
		if err := file.Close(); err != nil {
			logger.Error("error closing temporary backup", "error", err)
		}
	})
	defer closeFile()

	// Report snapshot errors here so GORM doesn't log shutdown as a SQL error.
	snapshot := s.db.Client().Session(&gorm.Session{Context: ctx, Logger: gormlogger.Discard})
	if err := snapshot.Exec("VACUUM INTO ?", file.Name()).Error; err != nil && !errors.Is(err, ctx.Err()) {
		logger.Error("error creating SQLite snapshot", "error", err)
		return
	}
	if ctx.Err() != nil {
		logger.Info("backup cancelled")
		return
	}

	logger.Info("sending to s3...")

	currTime := time.Now().Format("2006-01-02_15-04-05")
	key := "cocoon-backup-" + currTime + ".db"

	svc, err := s.s3Client(ctx)
	if err != nil {
		logger.Error("error creating s3 client", "error", err)
		return
	}

	uploadCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	idle := time.AfterFunc(time.Hour, cancel)
	defer idle.Stop()
	// The SDK also reads the whole file to hash it before sending the request.
	stopClose := context.AfterFunc(uploadCtx, closeFile)
	defer stopClose()
	if _, err := svc.PutObject(uploadCtx, &s3.PutObjectInput{
		Bucket: aws.String(s.s3Config.Bucket),
		Key:    aws.String(key),
		Body:   &backupBody{ReadSeeker: file, idle: idle},
	}, s3PutObjectOptions); err != nil {
		switch {
		case ctx.Err() != nil:
			logger.Info("backup cancelled")
		case uploadCtx.Err() != nil:
			logger.Error("backup upload stalled for an hour")
		default:
			logger.Error("error uploading file to s3", "error", err)
		}
		return
	}

	logger.Info("finished uploading backup to s3", "key", key, "duration", time.Since(start).Seconds())

	if err := os.WriteFile("last-backup.txt", []byte(time.Now().Format(time.RFC3339Nano)), 0644); err != nil {
		logger.Error("error recording backup completion", "error", err)
	}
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

	if s.s3Config.Region == "" {
		logger.Warn("no s3 region configured but backups are enabled. backups will not run.")
		return
	}

	if s.s3Config.Bucket == "" {
		logger.Warn("no s3 bucket configured but backups are enabled. backups will not run.")
		return
	}

	if s.s3Config.AccessKey == "" {
		logger.Warn("no s3 access key configured but backups are enabled. backups will not run.")
		return
	}

	if s.s3Config.SecretKey == "" {
		logger.Warn("no s3 secret key configured but backups are enabled. backups will not run.")
		return
	}

	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	stamp, err := os.ReadFile("last-backup.txt")
	lastBackup, parseErr := time.Parse(time.RFC3339Nano, string(stamp))
	if err != nil || parseErr != nil || time.Since(lastBackup) > time.Hour {
		s.doBackup(ctx)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.doBackup(ctx)
		}
	}
}
