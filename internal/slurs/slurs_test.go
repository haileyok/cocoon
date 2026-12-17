package slurs

import (
	"compress/gzip"
	"encoding/json"
	"os"
	"testing"
)

func TestHasMatchesReference(t *testing.T) {
	f, err := os.Open("testdata/slurs.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var cases [][2]any
	if err := json.NewDecoder(z).Decode(&cases); err != nil {
		t.Fatal(err)
	}
	refused, wrong := 0, 0
	for i, c := range cases {
		name, want := c[0].(string), c[1].(bool)
		if want {
			refused++
		}
		if Has(name) != want {
			wrong++
			t.Logf("case %d: got %v, the reference says %v", i, !want, want)
		}
	}
	if wrong > 0 || refused < 300 || len(cases)-refused < 300 {
		t.Fatalf("%d of %d cases differ; %d are slurs", wrong, len(cases), refused)
	}
}

func BenchmarkHas(b *testing.B) {
	for range b.N {
		Has("3k2yihcrlxs2c")
	}
}
