package server

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/sqliteread"
)

const (
	// preloadLatest is when preloadAtStart begins if the server doesn't listen yet.
	preloadLatest = 5 * time.Second
	// minPreloadAhead is how long before a backup preloadBefore begins at the latest.
	// It is enough for 1 GB on a slow disk.
	minPreloadAhead = 5 * time.Minute
)

// preloadAtStart reads SQLite's file once the server listens. A few migrations are done
// sooner than that would be, and would only wait for it. Those that take longer read
// much and need it. Migrations and requests get half of the disk: with less they wait
// for seconds, and with more, writes to large accounts wait for minutes.
func (s *Server) preloadAtStart(ctx context.Context, logger *slog.Logger, listening <-chan struct{}) {
	select {
	case <-listening:
	case <-time.After(preloadLatest):
	case <-ctx.Done():
		return
	}
	s.preload(ctx, logger, true, db.Half)
}

// preloadBefore reads SQLite's file again ahead of the backup at next, so that nobody
// waits for it: a tenth of the time, and early enough to be done by then even if
// nothing of it is cached any more: ten times as long as the slowest read so far took,
// and a little more. If it isn't done, the backup reads the rest at its own pace.
func (s *Server) preloadBefore(ctx context.Context, logger *slog.Logger, next time.Time) {
	longest := backupInterval / 2
	ahead := min(max(12*time.Duration(s.slowestPreload.Load()), minPreloadAhead), longest)
	select {
	case <-time.After(time.Until(next.Add(-ahead))):
	case <-ctx.Done():
		return
	}
	ctx, cancel := context.WithDeadline(ctx, next)
	defer cancel()
	s.preload(ctx, logger, false, db.Tenth)
	if ctx.Err() != nil {
		s.slowestPreload.Store(int64(longest)) // the next time as early as possible
	}
}

// preload reads SQLite's file into the page cache: see db.Preload. The server works
// without it, so it only logs errors. After the start it has less to say: usually all
// of the file is still cached.
func (s *Server) preload(ctx context.Context, logger *slog.Logger, atStart bool, pace db.Pace) {
	if s.db.Client().Name() != "sqlite" {
		return
	}
	sqlDB, err := s.db.Client().DB()
	if err != nil {
		logger.Error("reading the database file ahead failed", "error", err)
		return
	}
	read := s.preloadFile
	if read == nil {
		read = db.Preload
	}
	p, err := read(ctx, sqlDB, pace)
	busy := p.Took - p.Paused
	if p.Done && int64(busy) > s.slowestPreload.Load() {
		s.slowestPreload.Store(int64(busy))
	}
	mapped := false
	if pool, ok := s.db.Client().ConnPool.(*db.SQLitePool); ok && p.Done && atStart && s.mapDatabase {
		mapped = mapReads(ctx, logger, pool)
	}
	switch {
	case ctx.Err() != nil:
	case err != nil:
		logger.Warn("could not read the database file ahead; on a slow disk the first requests take longer", "error", err)
	case !atStart && busy < time.Second:
	case p.Done:
		logger.Info("read the database file ahead", "bytes", p.Size, "duration", p.Took.Round(time.Millisecond).String(), "paused", p.Paused.Round(time.Millisecond).String(), "mapped", mapped)
	case p.Size > 0:
		logger.Info("the database file is larger than the available memory, so it isn't read ahead; on a slow disk the first requests to an account take longer", "bytes", p.Size, "available", p.Room)
	}
}

// mapReads has queries read the database file from memory that the server shares with the
// system's page cache, if all of the file is there.
func mapReads(ctx context.Context, logger *slog.Logger, pool interface {
	MapReads(ctx context.Context, ended func(error)) error
}) bool {
	err := pool.MapReads(ctx, func(err error) {
		if errors.Is(err, sqliteread.ErrPage) {
			logger.Error("the disk couldn't read a part of the SQLite database file, or the file got shorter. The requests that need it fail. Check the disk's health, and have a backup ready")
			return
		}
		logger.Info("the SQLite database file isn't in memory as a whole any more, so the server reads it with system calls until its next start: that works too, but takes more of the CPU")
	})
	if err != nil && !errors.Is(err, sqliteread.ErrNotInMemory) && ctx.Err() == nil {
		logger.Info("reading the SQLite database file with system calls, as it can't be mapped into memory here: that works too, but takes more of the CPU", "error", err)
	}
	return err == nil
}
