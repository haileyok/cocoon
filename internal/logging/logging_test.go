package logging

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/logging/logtest"
)

func TestParseLevel(t *testing.T) {
	for in, want := range map[string]slog.Level{
		"":        slog.LevelInfo,
		"debug":   slog.LevelDebug,
		"DEBUG":   slog.LevelDebug,
		"info":    slog.LevelInfo,
		"warn":    slog.LevelWarn,
		"warning": slog.LevelWarn,
		"error":   slog.LevelError,
	} {
		got, err := ParseLevel(in)
		if err != nil || got != want {
			t.Errorf("ParseLevel(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	if _, err := ParseLevel("loud"); err == nil {
		t.Error("ParseLevel accepted an unknown level")
	}
}

func decodeLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	return logtest.Records(t, buf)
}

func TestNewEmitsOneJSONRecordWithCompactSource(t *testing.T) {
	var buf bytes.Buffer
	logger := New(&buf, slog.LevelInfo)
	logger.Info("hello", "did", "did:plc:abc")

	recs := decodeLines(t, &buf)
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1: %s", len(recs), buf.String())
	}
	rec := recs[0]
	if rec["msg"] != "hello" || rec["level"] != "INFO" || rec["did"] != "did:plc:abc" {
		t.Errorf("unexpected record: %v", rec)
	}
	src, ok := rec["source"].(string)
	if !ok {
		t.Fatalf("source = %#v, want a file:line string", rec["source"])
	}
	if !strings.HasPrefix(src, "logging/logging_test.go:") {
		t.Errorf("source = %q, want logging/logging_test.go:<line>", src)
	}
}

func TestNewHonoursLevel(t *testing.T) {
	for _, tc := range []struct {
		level     slog.Level
		wantDebug bool
		wantInfo  bool
	}{
		{slog.LevelDebug, true, true},
		{slog.LevelInfo, false, true},
		{slog.LevelWarn, false, false},
	} {
		var buf bytes.Buffer
		logger := New(&buf, tc.level)
		logger.Debug("d")
		logger.Info("i")
		logger.Warn("w")

		got := map[string]bool{}
		for _, rec := range decodeLines(t, &buf) {
			got[rec["msg"].(string)] = true
		}
		if got["d"] != tc.wantDebug || got["i"] != tc.wantInfo || !got["w"] {
			t.Errorf("level %v emitted %v", tc.level, got)
		}
	}
}
