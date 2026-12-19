package server

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/sqliteread"
)

const (
	// mapAgainFirst is how long after the mapping of the database file was given up the
	// server tries to have it back. Each time after that it waits twice as long, up to
	// mapAgainLongest: also if the mapping was back and didn't last that long. So where
	// memory is short all the time, the log gets a dozen lines in the first hour, and two
	// an hour after that.
	mapAgainFirst   = time.Minute
	mapAgainLongest = time.Hour
)

// mappedReads has queries read SQLite's file from memory that the server shares with the
// system's page cache, whenever all of the file is there: see db.SQLitePool.MapReads.
type mappedReads struct {
	s      *Server
	logger *slog.Logger
	pool   interface {
		MapReads(ctx context.Context, ended func(error)) error
	}
	mapped bool
	over   chan error // why the mapping is over, once each time
}

const notMappable = "reading the SQLite database file with system calls, as it can't be mapped into memory here: that works too, but takes more of the CPU"

// mapReads begins with it if the file is in memory. It returns nil where that can't be.
func (s *Server) mapReads(ctx context.Context, logger *slog.Logger, pool *db.SQLitePool, inMemory bool) *mappedReads {
	m := &mappedReads{s: s, logger: logger, pool: pool, over: make(chan error, 1)}
	if inMemory && !m.try(ctx) {
		return nil
	}
	return m
}

// try maps the file if it's in memory as a whole. It returns false if there's no use in
// trying again.
func (m *mappedReads) try(ctx context.Context) bool {
	err := m.pool.MapReads(ctx, func(err error) {
		m.say(err)
		m.over <- err // there's room: run takes it before it tries again
	})
	m.mapped = err == nil
	switch {
	case err == nil, errors.Is(err, sqliteread.ErrNotInMemory):
		return true
	case errors.Is(err, sqliteread.ErrPage):
		m.say(err)
	case ctx.Err() == nil:
		m.logger.Info(notMappable, "error", err)
	}
	return false
}

func (m *mappedReads) say(over error) {
	if errors.Is(over, sqliteread.ErrPage) {
		m.logger.Error("the disk couldn't read a part of the SQLite database file, or the file got shorter. The requests that need it fail. Check the disk's health, and have a backup ready")
		return
	}
	m.logger.Info("the SQLite database file isn't in memory as a whole any more, so the server reads it with system calls until it is again: that works too, but takes more of the CPU")
}

// run tries to have the mapping back whenever it's over, or if there was no room for the
// file at the start, until ctx ends.
func (m *mappedReads) run(ctx context.Context) {
	if m == nil {
		return
	}
	for wait := mapAgainFirst; ; wait = min(2*wait, mapAgainLongest) {
		if m.mapped {
			since := time.Now()
			select {
			case err := <-m.over:
				if errors.Is(err, sqliteread.ErrPage) {
					return
				}
			case <-ctx.Done():
				return
			}
			if time.Since(since) >= mapAgainLongest {
				wait = mapAgainFirst
			}
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return
		}
		if !m.try(ctx) {
			return
		}
		if !m.mapped && m.readAhead(ctx) && !m.try(ctx) {
			return
		}
		if m.mapped {
			m.logger.Info("the SQLite database file is in memory as a whole, so the server reads it from there now: that takes less of the CPU")
		}
	}
}

// readAhead reads the whole file, if there's room for it. It leaves the disk to requests
// most of the time, and to backups altogether.
//
// Until the mapping is back, only system calls count as use of the file's pages. Those keep
// fewer of them in memory than the mapping does, so the next peak can take them again.
func (m *mappedReads) readAhead(ctx context.Context) (done bool) {
	ctx, end, ok := m.s.wholeReads.giveWay(ctx)
	if !ok {
		return false
	}
	defer end()
	sqlDB, err := m.s.db.Client().DB()
	if err != nil {
		return false
	}
	p, err := m.s.readFileAhead(ctx, sqlDB, db.Tenth)
	return err == nil && p.Done
}

// wholeReads knows who reads all of SQLite's file, or as much, which takes a slow disk
// minutes. Backups, and what is read ahead for them, go before what the mapping needs.
type wholeReads struct {
	mu      sync.Mutex
	backups int
	stop    func() // ends the reads for the mapping and waits for that, or nil
}

// begin says that a backup reads the file, until end is called.
func (w *wholeReads) begin() (end func()) {
	w.mu.Lock()
	w.backups++
	stop := w.stop
	w.mu.Unlock()
	if stop != nil {
		stop()
	}
	return func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.backups--
	}
}

// giveWay returns a context for reads that end when a backup begins, and false while one
// runs. The caller has to call end once it doesn't read any more.
func (w *wholeReads) giveWay(ctx context.Context) (_ context.Context, end func(), ok bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.backups > 0 {
		return ctx, nil, false
	}
	ctx, cancel := context.WithCancel(ctx)
	ended := make(chan struct{})
	w.stop = func() {
		cancel()
		<-ended
	}
	return ctx, func() {
		w.mu.Lock()
		w.stop = nil
		w.mu.Unlock()
		cancel()
		close(ended)
	}, true
}
