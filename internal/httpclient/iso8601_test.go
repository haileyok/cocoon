package httpclient

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestFormatISO8601UsesUTC formats a non-UTC time: the layout's Z is a
// literal, so the wall clock must be converted to UTC first.
func TestFormatISO8601UsesUTC(t *testing.T) {
	at := time.Date(2026, 12, 16, 9, 30, 0, 123_000_000, time.FixedZone("UTC-8", -8*60*60))
	if got, want := FormatISO8601(at), "2026-12-16T17:30:00.123Z"; got != want {
		t.Fatalf("FormatISO8601 = %q, want %q", got, want)
	}
	parsed, err := time.Parse(time.RFC3339Nano, FormatISO8601(at))
	if err != nil || !parsed.Equal(at) {
		t.Fatalf("FormatISO8601 does not round-trip: %v %v", parsed, err)
	}
}

// TestNoDirectISO8601Format keeps every caller on FormatISO8601: formatting a
// time with the ISO8601 layout directly writes local time labelled as UTC on
// a host whose zone is not UTC.
func TestNoDirectISO8601Format(t *testing.T) {
	direct := regexp.MustCompile(`\.Format\(\s*httpclient\.ISO8601\s*\)`)
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			// compat is a separate module that pins indigo parity.
			if name := d.Name(); path != root && (name == "compat" || name == "third_party" || name == "vendor" || strings.HasPrefix(name, ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(src), "\n") {
			if direct.MatchString(line) {
				t.Errorf("%s:%d formats with httpclient.ISO8601 directly; use httpclient.FormatISO8601: %s", path, i+1, strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
