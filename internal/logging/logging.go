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
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level:       level,
		AddSource:   true,
		ReplaceAttr: compactSource,
	}))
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
