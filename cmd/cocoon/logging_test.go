package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// The run command's logger must honour --log-level (COCOON_LOG_LEVEL) and
// --debug (DEBUG) on its own: there is no second level filter in front of it.
func TestNewServeLogger(t *testing.T) {
	for _, tc := range []struct {
		level     string
		debug     bool
		wantDebug bool
		wantInfo  bool
		wantWarn  string
	}{
		{level: "debug", wantDebug: true, wantInfo: true},
		{level: "info", wantInfo: true},
		{level: "", wantInfo: true},
		{level: "warn"},
		{level: "error"},
		{level: "info", debug: true, wantDebug: true, wantInfo: true},
		{level: "loud", wantInfo: true, wantWarn: "unknown log level, using info"},
	} {
		var buf bytes.Buffer
		logger := newServeLogger(&buf, tc.level, tc.debug)
		logger.Debug("d")
		logger.Info("i")

		got := map[string]bool{}
		var warning string
		for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
			if line == "" {
				continue
			}
			var rec map[string]any
			if err := json.Unmarshal([]byte(line), &rec); err != nil {
				t.Fatalf("level %q: line is not JSON: %q", tc.level, line)
			}
			msg, _ := rec["msg"].(string)
			got[msg] = true
			if rec["level"] == "WARN" {
				warning = msg
			}
		}
		if got["d"] != tc.wantDebug || got["i"] != tc.wantInfo || warning != tc.wantWarn {
			t.Errorf("level %q debug %t: emitted %v, warning %q", tc.level, tc.debug, got, warning)
		}
	}
}
