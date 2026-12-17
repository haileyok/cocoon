package lexdata

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jcalabro/atmos/cbor"
)

// inputCase is one entry of testdata/input.json, written by input.mjs from
// the reference PDS's own code.
type inputCase struct {
	In     json.RawMessage `json:"in"`
	Err    string          `json:"err"`
	CBOR   string          `json:"cbor"`
	Blobs  []string        `json:"blobs"`
	Legacy string          `json:"legacy"`
}

func (c inputCase) text(t *testing.T) string {
	t.Helper()
	var s string
	if json.Unmarshal(c.In, &s) == nil {
		return s
	}
	var parts []json.RawMessage
	if err := json.Unmarshal(c.In, &parts); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, p := range parts {
		if json.Unmarshal(p, &s) == nil {
			b.WriteString(s)
			continue
		}
		var run string
		var n int
		if err := json.Unmarshal(p, &[]any{&run, &n}); err != nil {
			t.Fatal(err)
		}
		b.WriteString(strings.Repeat(run, n))
	}
	return b.String()
}

func TestParseInputMatchesReference(t *testing.T) {
	raw, err := os.ReadFile("testdata/input.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []inputCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	var accepted, refused, otherHash, widerLegacy int
	for _, c := range cases {
		in := c.text(t)
		name := fmt.Sprintf("%.300q", in)
		v, err := ParseInput([]byte(in))
		if c.Err != "" {
			refused++
			if err == nil || err.Error() != c.Err {
				t.Errorf("%s: error %v, the reference says %s", name, err, c.Err)
			}
			continue
		}
		accepted++
		if err != nil {
			// A blob's CID may have any hash in the reference, which then
			// finds no such blob. cocoon's CIDs are all SHA-256.
			if err.Error() == "Invalid blob object" && strings.Contains(in, `"ref":{"$link":"bafkr4`) {
				otherHash++
				continue
			}
			t.Errorf("%s: %v, the reference accepts it", name, err)
			continue
		}
		b, err := EncodeInput(v)
		if err != nil {
			t.Errorf("%s: encoding: %v", name, err)
			continue
		}
		if c.CBOR != "" && hex.EncodeToString(b) != c.CBOR {
			t.Errorf("%s: CBOR\n got %x\nwant %s", name, b, c.CBOR)
		}
		blobs, err := InputBlobs(v)
		if err != nil && err.Error() != "Legacy blobs are not allowed ("+c.Legacy+")" && looksLegacy(v) {
			widerLegacy++
			continue
		}
		if c.Legacy != "" {
			if want := "Legacy blobs are not allowed (" + c.Legacy + ")"; err == nil || err.Error() != want {
				t.Errorf("%s: blobs error %v, want %s", name, err, want)
			}
			continue
		}
		var got []string
		for _, b := range blobs {
			got = append(got, fmt.Sprintf("%s %s %d", b.Ref, b.MimeType, b.Size))
		}
		if err != nil || !slices.Equal(got, c.Blobs) {
			t.Errorf("%s: blobs %q, %v, want %q", name, got, err, c.Blobs)
		}
		// What is stored must be readable again.
		if o, ok := v.(*Object); ok && !o.IsBlob() {
			if _, err := DecodeStoredRecord(b); err != nil {
				t.Errorf("%s: stored record unreadable: %v", name, err)
			}
		}
	}
	t.Logf("%d accepted, %d refused; refused only here: %d blobs with another hash, %d unusual legacy blobs", accepted, refused, otherHash, widerLegacy)
	if accepted < 500 || refused < 500 || otherHash > 10 || widerLegacy > 150 {
		t.Fatal("the fixture does not cover what it should")
	}
}

// looksLegacy reports whether v holds an object that legacyBlobCID refuses
// and the reference does not: not a raw CID in its usual text form, or no
// media type.
func looksLegacy(v any) bool {
	switch x := v.(type) {
	case []any:
		return slices.ContainsFunc(x, looksLegacy)
	case *Object:
		if s, ok := x.legacyBlobCID(); ok {
			mime, _ := x.Get("mimeType")
			return mime == "" || !ValidCIDString(s) || !strings.HasPrefix(s, "bafk")
		}
		return slices.ContainsFunc(x.Fields, func(f Field) bool { return looksLegacy(f.Value) })
	}
	return false
}

// The reference parses with JavaScript's JSON.parse; ours must take exactly
// what encoding/json takes.
func FuzzParseInputSyntax(f *testing.F) {
	for _, s := range []string{
		`{"a":[1,-0.5e+3,"\ud83d\ude00\n"],"b":{"c":null,"d":true}}`, `{"a":1,}`, `[1,]`, `01`, `-`, `1.`, `.5`, `1e`, `"\x"`, `"\u12"`,
		"\"\x01\"", "\"\xff\"", `{"a" 1}`, `{a:1}`, `tru`, `nul`, ``, ` `, `1 2`, `"abc`, `[`, `{`, `{"a":`, "\ufeff1", `"\ud800\u"`, `"\ud800\u12"`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		p := jsonParser{buf: in}
		p.space()
		_, err := p.value(0)
		if p.space(); err == nil && p.pos != len(in) {
			err = p.syntax()
		}
		if ok := json.Valid(in); ok != (err == nil) {
			t.Fatalf("%q: json.Valid is %v, the parser says %v", in, ok, err)
		}
	})
}

func TestEncodeInputMatchesEncodeCBOR(t *testing.T) {
	for _, in := range []string{
		`{"$type":"app.bsky.feed.post","text":"hi","createdAt":"2024-01-01T00:00:00Z","langs":["en"],"n":-5}`,
		`{"bb":1,"a":{"$bytes":"aGk="},"c":[null,true,{"z":1,"y":2}]}`,
	} {
		v, err := ParseInput([]byte(in))
		if err != nil {
			t.Fatal(err)
		}
		got, err := EncodeInput(v)
		if err != nil {
			t.Fatal(err)
		}
		m, err := DecodeCBOR(got)
		if err != nil {
			t.Fatal(err)
		}
		want, err := EncodeCBOR(m)
		if err != nil || string(got) != string(want) {
			t.Fatalf("%s: %x, EncodeCBOR writes %x, %v", in, got, want, err)
		}
	}
}

func TestEncodeInputSizeLimit(t *testing.T) {
	// 1e15 takes four bytes of JSON and nine of CBOR, so a request inside the
	// body limit can hold a record the stored-record reader would refuse.
	v, err := ParseInput([]byte(`{"a":[` + strings.Repeat("1e15,", 120000) + `0]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := EncodeInput(v); err == nil || !strings.HasPrefix(err.Error(), "Record too large") {
		t.Fatalf("err = %v", err)
	}
}

func TestParseInputLimits(t *testing.T) {
	if _, err := ParseInput([]byte(`{"a":[` + strings.Repeat("0,", MaxCBORContainerLen-1) + `0]}`)); err != nil {
		t.Fatalf("largest array: %v", err)
	}
	var b strings.Builder
	b.WriteByte('{')
	for i := range MaxCBORContainerLen + 1 {
		fmt.Fprintf(&b, `"k%d":0,`, i)
	}
	if _, err := ParseInput([]byte(strings.TrimSuffix(b.String(), ",") + "}")); err == nil || err.Error() != "Object has too many entries" {
		t.Fatalf("oversized object: %v", err)
	}
}

func BenchmarkRecordInput(b *testing.B) {
	in := []byte(`{"$type":"app.bsky.feed.post","text":"hello world, this is a post with a link https://example.com","createdAt":"2024-01-01T00:00:00.000Z","langs":["en"],"facets":[{"index":{"byteStart":45,"byteEnd":64},"features":[{"$type":"app.bsky.richtext.facet#link","uri":"https://example.com"}]}]}`)
	b.Run("ParseInput+EncodeInput", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			v, err := ParseInput(in)
			if err != nil {
				b.Fatal(err)
			}
			d, err := EncodeInput(v)
			if err != nil {
				b.Fatal(err)
			}
			cbor.ComputeCID(cbor.CodecDagCBOR, d)
		}
	})
	b.Run("ParseJSON+EncodeCBOR", func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			v, err := ParseJSON(in)
			if err != nil {
				b.Fatal(err)
			}
			d, err := EncodeCBOR(v)
			if err != nil {
				b.Fatal(err)
			}
			cbor.ComputeCID(cbor.CodecDagCBOR, d)
		}
	})
}
