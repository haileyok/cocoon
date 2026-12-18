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
	s.preload(ctx, logger, func() bool { return time.Since(start) < startRush })
}

// preload reads SQLite's file into the page cache: see db.Preload. The server works
// without it, so it only logs errors. Before each backup it has less to say than at
// the start: usually all of the file is still cached.
func (s *Server) preload(ctx context.Context, logger *slog.Logger, rush func() bool) {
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
	p, err := read(ctx, sqlDB, rush)
	switch {
	case ctx.Err() != nil:
	case err != nil:
		logger.Warn("could not read the database file ahead; on a slow disk the first requests take longer", "error", err)
	case rush == nil && p.Took < time.Second:
	case p.Done:
		logger.Info("read the database file ahead", "bytes", p.Size, "duration", p.Took.Round(time.Millisecond).String())
	case p.Size > 0:
		logger.Info("the database file is larger than the available memory, so it isn't read ahead; on a slow disk the first requests to an account take longer", "bytes", p.Size, "available", p.Room)
	}
}
