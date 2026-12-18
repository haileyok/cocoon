// Package logging builds cocoon's process logger: one JSON object per line,
// so that log pipelines such as Loki can parse every record.
package logging

import (
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// ParseLevel parses a log level name (debug, info, warn, error, any case). An
// empty string means info.
func ParseLevel(s string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return slog.LevelInfo, nil
	case "warning":
		return slog.LevelWarn, nil
	}
	var level slog.Level
	if err := level.UnmarshalText([]byte(s)); err != nil {
		return slog.LevelInfo, fmt.Errorf("unknown log level %q", s)
	}
	return level, nil
}

// New returns a logger that writes JSON records at or above level to w. The
// source attribute is shortened to "dir/file.go:line" (see Source).
func New(w io.Writer, level slog.Leveler) *slog.Logger {
	lines := &lineWriter{w: w}
	return slog.New(handler{slog.NewJSONHandler(lines, &slog.HandlerOptions{
		Level:       level,
		AddSource:   true,
		ReplaceAttr: compactSource,
	}), lines})
}

type handler struct {
	slog.Handler
	lines *lineWriter
}

// lineWriter writes one line at a time.
type lineWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lineWriter) Write(line []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(line)
}

// Lines returns where a logger from New writes its lines, for one who puts them
// together without it. A Write is one whole line. It returns nil for any other
// logger, also for one that With made, since that adds to every line.
func Lines(l *slog.Logger) io.Writer {
	if h, ok := l.Handler().(handler); ok {
		return h.lines
	}
	return nil
}

func compactSource(groups []string, a slog.Attr) slog.Attr {
	if len(groups) > 0 || a.Key != slog.SourceKey {
		return a
	}
	// A record without a PC, such as the gorm logger's (which adds its own
	// source attribute), gets an empty source that slog leaves out. Keep it
	// empty, or the key would be written twice.
	src, ok := a.Value.Any().(*slog.Source)
	if !ok || src == nil || src.File == "" {
		return a
	}
	return slog.String(slog.SourceKey, Source(src.File, src.Line))
}

// Source formats a source position as "dir/file.go:line".
func Source(file string, line int) string {
	file = filepath.Join(filepath.Base(filepath.Dir(file)), filepath.Base(file))
	return file + ":" + strconv.Itoa(line)
}
