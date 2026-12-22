// Package logging builds cocoon's process logger: one JSON object per line,
// so that log pipelines such as Loki can parse every record.
package logging

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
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
	lines := newLines(w)
	return slog.New(handler{waiting{slog.NewJSONHandler(lines, &slog.HandlerOptions{
		Level:       level,
		AddSource:   true,
		ReplaceAttr: compactSource,
	}), lines}})
}

// handler is that of a logger to which With has added nothing.
type handler struct{ waiting }

// waiting has whoever logs an error wait until it's written.
type waiting struct {
	slog.Handler
	lines *Lines
}

func (h waiting) Handle(ctx context.Context, r slog.Record) error {
	err := h.Handler.Handle(ctx, r)
	if r.Level >= slog.LevelError {
		h.lines.Wait()
	}
	return err
}

func (h waiting) WithAttrs(attrs []slog.Attr) slog.Handler {
	return waiting{h.Handler.WithAttrs(attrs), h.lines}
}

func (h waiting) WithGroup(name string) slog.Handler {
	return waiting{h.Handler.WithGroup(name), h.lines}
}

// LinesOf returns where a logger from New writes its lines, for one who puts them
// together without it. It returns nil for any other logger, also for one that With made,
// since that adds to every line.
func LinesOf(l *slog.Logger) *Lines {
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
