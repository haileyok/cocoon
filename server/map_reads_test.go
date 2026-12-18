package server

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"syscall"
	"testing"
)

type fakeMapper struct {
	err    error
	failed *func()
}

func (f fakeMapper) MapReads(_ context.Context, failed func()) error {
	*f.failed = failed
	return f.err
}

// TestMapReadsLogs: one line where the database can't be mapped, one for a page that can't
// be read, and none if all is well.
func TestMapReadsLogs(t *testing.T) {
	var out bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&out, nil))
	var failed func()
	mapReads(t.Context(), logger, fakeMapper{nil, &failed})
	if out.Len() > 0 {
		t.Errorf("logged %s", &out)
	}
	failed()
	if got := out.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "level=ERROR") {
		t.Errorf("logged %s", got)
	}
	out.Reset()
	mapReads(t.Context(), logger, fakeMapper{syscall.ENODEV, &failed})
	if got := out.String(); strings.Count(got, "\n") != 1 || !strings.Contains(got, "level=INFO") || !strings.Contains(got, `error="no such device"`) {
		t.Errorf("logged %s", got)
	}
}
