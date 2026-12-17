package scopes

import (
	"bufio"
	"encoding/json"
	"os"
	"testing"
)

// testdata/supported.jsonl is the answer of the reference's
// isAtprotoOauthScope (packages/oauth/oauth-scopes) for each scope. For the
// one with a bad percent escape it throws, which is recorded as false.
func TestSupportedMatchesReference(t *testing.T) {
	f, err := os.Open("testdata/supported.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	lines := bufio.NewScanner(f)
	n := 0
	for lines.Scan() {
		var row [2]any
		if err := json.Unmarshal(lines.Bytes(), &row); err != nil {
			t.Fatal(err)
		}
		raw, want := row[0].(string), row[1].(bool)
		n++
		if got := Supported(raw); got != want {
			t.Errorf("Supported(%q) = %v, want %v", raw, got, want)
		}
		if _, err := Parse(raw); err != nil && want && !meaningless[raw] {
			t.Errorf("Parse refuses a supported scope, so it would grant nothing: %v", err)
		}
	}
	if lines.Err() != nil || n < 100 {
		t.Fatalf("read %d rows: %v", n, lines.Err())
	}
}

// Accept patterns the reference allows but that match no media type.
var meaningless = map[string]bool{"blob:im*age/*": true, "blob:image/png;q=1": true}

func TestFilterSupported(t *testing.T) {
	for scope, want := range map[string]string{
		"atproto":                          "atproto",
		"atproto atproto":                  "atproto",
		"foo:bar atproto transition:bogus": "atproto",
		"atproto repo:notannsid repo:app.bsky.feed.post account:bogus": "atproto repo:app.bsky.feed.post",
		"foo:bar": "",
		"":        "",
	} {
		if got := FilterSupported(scope); got != want {
			t.Errorf("FilterSupported(%q) = %q, want %q", scope, got, want)
		}
	}
}
