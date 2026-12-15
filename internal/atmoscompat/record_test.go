package atmoscompat

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atdata"
	acbor "github.com/jcalabro/atmos/cbor"

	"github.com/haileyok/cocoon/internal/atmoscompat/legacyrecord"
)

// Record CBOR built from the same JSON is byte-identical, and atmos renders
// stored CBOR back to the same JSON indigo does (getRecord output).
func TestRecordParity(t *testing.T) {
	blob := rawCID([]byte("img")).String()
	link := dagCID([]byte("x")).String()
	for name, j := range map[string]string{
		"post":   `{"$type":"app.bsky.feed.post","text":"héllo 🙂","createdAt":"2026-12-14T00:00:00.000Z","langs":["en"],"facets":[{"index":{"byteStart":0,"byteEnd":2}}]}`,
		"images": `{"$type":"app.bsky.feed.post","text":"x","embed":{"$type":"app.bsky.embed.images","images":[{"alt":"","image":{"$type":"blob","ref":{"$link":"` + blob + `"},"mimeType":"image/png","size":123}}]},"createdAt":"2026-12-14T00:00:00.000Z"}`,
		"like":   `{"$type":"app.bsky.feed.like","subject":{"uri":"at://did:plc:abc/app.bsky.feed.post/3l3qo2vutsw2b","cid":"` + link + `"},"createdAt":"2026-12-14T00:00:00.000Z"}`,
		"atoms":  `{"$type":"x.y.z","b":{"$bytes":"aGVsbG8"},"l":{"$link":"` + link + `"},"n":null,"neg":-5,"big":9007199254740991,"t":true,"arr":[1,[2,{}]]}`,
	} {
		t.Run(name, func(t *testing.T) {
			ib, ab := bothFromJSON(t, j)
			if !bytes.Equal(ib, ab) {
				t.Fatalf("record CBOR differs\n indigo=%x\n atmos =%x", ib, ab)
			}
			assertSameJSON(t, ib)
		})
	}
}

func bothFromJSON(t *testing.T, j string) (indigo, atmos []byte) {
	t.Helper()
	im, err := atdata.UnmarshalJSON([]byte(j))
	if err != nil {
		t.Fatalf("indigo json: %v", err)
	}
	ib, err := atdata.MarshalCBOR(im)
	if err != nil {
		t.Fatal(err)
	}
	av, err := acbor.FromJSON([]byte(j))
	if err != nil {
		t.Fatalf("atmos FromJSON: %v", err)
	}
	ab, err := acbor.Marshal(av)
	if err != nil {
		t.Fatalf("atmos Marshal: %v", err)
	}
	return ib, ab
}

func assertSameJSON(t *testing.T, cb []byte) {
	t.Helper()
	im, err := atdata.UnmarshalCBOR(cb)
	if err != nil {
		t.Fatal(err)
	}
	ij, err := json.Marshal(im)
	if err != nil {
		t.Fatal(err)
	}
	av, err := acbor.Unmarshal(cb)
	if err != nil {
		t.Fatal(err)
	}
	aj, err := acbor.ToJSON(av)
	if err != nil {
		t.Fatal(err)
	}
	var x, y any
	if err := json.Unmarshal(ij, &x); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(aj, &y); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(x, y) {
		t.Fatalf("JSON differs\n indigo=%s\n atmos =%s", ij, aj)
	}
}

// Known difference 2: from JSON, indigo rewrites a legacy blob {cid,mimeType}
// to {$type:blob,ref,size:-1,mimeType}; atmos keeps it as written. Decision 1
// keeps indigo's rewrite on new writes, so Step 3 must reproduce it.
func TestLegacyBlobFromJSONKnownDifference(t *testing.T) {
	blob := rawCID([]byte("img")).String()
	ib, ab := bothFromJSON(t, `{"$type":"x.y.z","legacyBlob":{"cid":"`+blob+`","mimeType":"image/jpeg"}}`)
	if bytes.Equal(ib, ab) {
		t.Fatal("atmos now rewrites legacy blobs like indigo; drop this known difference")
	}
	iv, err := acbor.Unmarshal(ib)
	if err != nil {
		t.Fatal(err)
	}
	got := iv.(map[string]any)["legacyBlob"].(map[string]any)
	if got["$type"] != "blob" || got["size"] != int64(-1) || got["mimeType"] != "image/jpeg" {
		t.Fatalf("indigo rewrite changed shape: %#v", got)
	}
	av, err := acbor.Unmarshal(ab)
	if err != nil {
		t.Fatal(err)
	}
	if lb := av.(map[string]any)["legacyBlob"].(map[string]any); len(lb) != 2 || lb["cid"] != blob {
		t.Fatalf("atmos legacy blob changed shape: %#v", lb)
	}
}

// Known difference 1: which stored CBOR each decoder accepts. Cocoon reads
// records with internal/atmoscompat/legacyrecord (atdata, then a go-ipld-cbor fallback).
// This pins atdata, cocoon's reader and atmos, so Step 3 can keep cocoon's
// acceptance set exactly.
func TestStoredRecordLeniency(t *testing.T) {
	const tail = "6524747970656178" // "$type": "x"
	zeros := strings.Repeat("00", 32)
	cases := []struct {
		name                 string
		hex                  string
		atdata, cocoon, atmo bool // whether each decoder accepts
	}{
		{"canonical", "a2" + "6166" + "01" + tail, true, true, true},
		{"float64", "a2" + "6166" + "fb3ff8000000000000" + tail, false, true, true},
		{"float64-integral", "a2" + "6166" + "fb4000000000000000" + tail, true, true, true},
		{"float32", "a2" + "6166" + "fa3fc00000" + tail, false, true, false},
		{"float16", "a2" + "6166" + "f93e00" + tail, false, true, false},
		{"unsorted-keys", "a2" + tail + "6166" + "01", true, true, false},
		{"nonminimal-int", "a2" + "6166" + "1801" + tail, true, true, false},
		{"undefined", "a2" + "6166" + "f7" + tail, true, true, false},
		{"indefinite-array", "a2" + "6166" + "9f01ff" + tail, true, true, false},
		{"tag-0", "a2" + "6166" + "c001" + tail, false, false, false},
		{"cid-v0-link", "a2" + "6166" + "d82a582300" + "1220" + zeros + tail, true, true, false},
		{"cid-blake3-link", "a2" + "6166" + "d82a582500" + "0171" + "1e20" + zeros + tail, true, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := hex.DecodeString(tc.hex)
			if err != nil {
				t.Fatal(err)
			}
			_, ierr := atdata.UnmarshalCBOR(b)
			_, cerr := legacyrecord.Unmarshal(b)
			_, aerr := acbor.Unmarshal(b)
			if (ierr == nil) != tc.atdata || (cerr == nil) != tc.cocoon || (aerr == nil) != tc.atmo {
				t.Errorf("accept: atdata=%v (want %v, err %v) cocoon=%v (want %v, err %v) atmos=%v (want %v, err %v)",
					ierr == nil, tc.atdata, ierr, cerr == nil, tc.cocoon, cerr, aerr == nil, tc.atmo, aerr)
			}
		})
	}
}
