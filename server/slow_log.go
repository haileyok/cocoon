package server

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// When a disk or the whole machine is in trouble, every statement is slow. A line for each
// would bury what else the log says about it: there were 50,000 in 15 minutes once. So the
// first slowLines of them in each slowWindow have one, and the others share one after it.
const (
	slowLines  = 20
	slowWindow = time.Minute
)

// slowLogHandler is for gorm's logger, which reports each statement that is slower than
// db.SlowQuery. Those that failed are not limited.
type slowLogHandler struct {
	slog.Handler
	slow *slowStatements
}

// slowStatements are those since the window began, which the first of them does.
type slowStatements struct {
	mu      sync.Mutex
	lines   int
	more    int // that have no line
	slowest time.Duration
	sql     string // of the slowest of these
}

func (h slowLogHandler) Handle(ctx context.Context, r slog.Record) error {
	if took, err := time.ParseDuration(traced(r, "duration")); err == nil && r.Level == slog.LevelWarn && !h.takeLine(took, r) {
		return nil
	}
	return h.Handler.Handle(ctx, r)
}

// takeLine tells whether the statement may have a line of its own, and counts it if not.
func (h slowLogHandler) takeLine(took time.Duration, r slog.Record) bool {
	s := h.slow
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lines == 0 {
		time.AfterFunc(slowWindow, h.endWindow)
	}
	if s.lines < slowLines {
		s.lines++
		return true
	}
	if s.more++; took > s.slowest {
		s.slowest, s.sql = took, traced(r, "sql")
	}
	return false
}

func (h slowLogHandler) endWindow() {
	s := h.slow
	s.mu.Lock()
	more, slowest, sql := s.more, s.slowest, s.sql
	s.lines, s.more, s.slowest, s.sql = 0, 0, 0, ""
	s.mu.Unlock()
	if more > 0 {
		slog.New(h.Handler).Warn("more statements were slow in the last minute", "statements", more, "slowest", slowest.String(), "sql", sql)
	}
}

func (h slowLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return slowLogHandler{h.Handler.WithAttrs(attrs), h.slow}
}

func (h slowLogHandler) WithGroup(name string) slog.Handler {
	return slowLogHandler{h.Handler.WithGroup(name), h.slow}
}
