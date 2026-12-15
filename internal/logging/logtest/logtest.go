// Package logtest checks log output in tests.
package logtest

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// Records parses buf as newline-delimited JSON and fails the test on any line
// that is not a single JSON object, or that repeats a top-level key (log
// pipelines disagree on which value of a repeated key wins).
func Records(t testing.TB, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	if buf.Len() == 0 {
		return nil
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n") {
		rec, err := decode(line)
		if err != nil {
			t.Fatalf("bad log line %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

func decode(line string) (map[string]any, error) {
	var rec map[string]any
	if err := json.Unmarshal([]byte(line), &rec); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(line))
	if _, err := dec.Token(); err != nil { // {
		return nil, err
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key := tok.(string)
		if seen[key] {
			return nil, &duplicateKeyError{key}
		}
		seen[key] = true
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
	}
	return rec, nil
}

type duplicateKeyError struct{ key string }

func (e *duplicateKeyError) Error() string { return "duplicate key " + e.key }
