package lexicon

import (
	"compress/gzip"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// TestStringsAgainstReference compares the string formats and the grapheme
// count with what the reference says of the same strings. testdata/strings.mjs
// makes them.
func TestStringsAgainstReference(t *testing.T) {
	f, err := os.Open("testdata/strings.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var want struct {
		Formats   map[string]string // the valid ones, separated by spaces
		Graphemes map[string]int
	}
	if err := json.NewDecoder(z).Decode(&want); err != nil {
		t.Fatal(err)
	}
	if len(want.Formats) < 10_000 || len(want.Graphemes) < 9_000 {
		t.Fatalf("only %d strings and %d texts", len(want.Formats), len(want.Graphemes))
	}
	differ := map[string]int{}
	for s, valid := range want.Formats {
		for name, format := range formats {
			if got := format.check(s); got != slices.Contains(strings.Fields(valid), name) {
				if differ[name]++; differ[name] <= 10 {
					t.Errorf("%s %.200q: got %v", name, s, got)
				}
			}
		}
	}
	for s, n := range want.Graphemes {
		if got := countGraphemes(s); got != n {
			if differ["graphemes"]++; differ["graphemes"] <= 10 {
				t.Errorf("graphemes of %+q: got %d, want %d", s, got, n)
			}
		}
	}
	if len(differ) > 0 {
		t.Errorf("differences by kind: %v", differ)
	}
}
