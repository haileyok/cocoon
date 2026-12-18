package server

import (
	"context"
	"log/slog"
	"time"

	"github.com/haileyok/cocoon/internal/db"
)

const (
	// startRush is how long db.Preload may keep the disk busy at a start.
	startRush = 30 * time.Second
	// preloadLatest is when that begins if the server doesn't listen yet.
	preloadLatest = 5 * time.Second
	// minPreloadAhead is how long before a backup preloadBefore begins at the latest.
	// It is enough for 1 GB on a slow disk.
	minPreloadAhead = 5 * time.Minute
)

// preloadAtStart reads SQLite's file once the server listens. A few migrations are done
// sooner than that would be, and would only wait for it. Those that take longer read
// much and need it.
func (s *Server) preloadAtStart(ctx context.Context, logger *slog.Logger, listening <-chan struct{}) {
	select {
	case <-listening:
	case <-time.After(preloadLatest):
	case <-ctx.Done():
		return
	}
	start := time.Now()
	s.preload(ctx, logger, true, func() db.Pace {
		if time.Since(start) < startRush {
			return db.Rush
		}
		return db.One
	})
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
	s.preload(ctx, logger, false, func() db.Pace { return db.Tenth })
	if ctx.Err() != nil {
		s.slowestPreload.Store(int64(longest)) // the next time as early as possible
	}
}

// preload reads SQLite's file into the page cache: see db.Preload. The server works
// without it, so it only logs errors. After the start it has less to say: usually all
// of the file is still cached.
func (s *Server) preload(ctx context.Context, logger *slog.Logger, atStart bool, pace func() db.Pace) {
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
	switch {
	case ctx.Err() != nil:
	case err != nil:
		logger.Warn("could not read the database file ahead; on a slow disk the first requests take longer", "error", err)
	case !atStart && busy < time.Second:
	case p.Done:
		logger.Info("read the database file ahead", "bytes", p.Size, "duration", p.Took.Round(time.Millisecond).String(), "paused", p.Paused.Round(time.Millisecond).String())
	case p.Size > 0:
		logger.Info("the database file is larger than the available memory, so it isn't read ahead; on a slow disk the first requests to an account take longer", "bytes", p.Size, "available", p.Room)
	}
}
