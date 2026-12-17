package backlinks

import (
	"fmt"
	"testing"

	"github.com/haileyok/cocoon/internal/lexdata"
)

func encode(t *testing.T, record map[string]any) []byte {
	t.Helper()
	b, err := lexdata.EncodeCBOR(record)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The keys of an account are next to each other in the index, so that its
// likes share index pages.
func TestKeyGroupsByAccount(t *testing.T) {
	high := map[string]int64{}
	seen := map[int64]string{}
	for _, did := range []string{"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", "did:web:example.com"} {
		for _, collection := range Collections {
			for i := range 50 {
				key := Key(did, collection, encode(t, map[string]any{"subject": fmt.Sprintf("did:plc:%d", i)}))
				name := fmt.Sprint(did, collection, i)
				if key == nil || *key == 0 {
					t.Fatalf("%s: key %v", name, key)
				}
				if other, ok := seen[*key]; ok {
					t.Fatalf("%s and %s have one key", name, other)
				}
				seen[*key] = name
				if h, ok := high[did]; ok && h != *key>>32 {
					t.Fatalf("%s: high half %x, want %x", name, *key>>32, h)
				}
				high[did] = *key >> 32
			}
		}
	}
	if high["did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"] == high["did:plc:bbbbbbbbbbbbbbbbbbbbbbbb"] {
		t.Error("two accounts have the same high half")
	}
}

// 0 means that a record has no subject, and nil that it is in none of the
// collections. A record with a subject gets neither, whatever it hashes to.
func TestKeySpecialValues(t *testing.T) {
	if key := join(0, 0); key == 0 {
		t.Error("a subject has key 0")
	}
	if a, b := join(0, 1), join(1, 0); a != 1 || b != 1<<32 {
		t.Errorf("keys %x and %x", a, b)
	}
	const did = "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"
	for name, record := range map[string][]byte{"no subject": encode(t, map[string]any{}), "not CBOR": {0xff}} {
		if key := Key(did, "app.bsky.graph.follow", record); key == nil || *key != 0 {
			t.Errorf("%s: key %v, want 0", name, key)
		}
	}
	if key := Key(did, "app.bsky.feed.post", encode(t, map[string]any{"subject": did})); key != nil {
		t.Errorf("a post has key %d", *key)
	}
}
