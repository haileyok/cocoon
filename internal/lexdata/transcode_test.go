package lexdata

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/jcalabro/atmos/cbor"
)

// longWay is how records were turned into JSON before transcode, and what it
// has to agree with.
func longWay(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// checkTranscode compares both ways for b, and tells if transcode took it.
func checkTranscode(t *testing.T, b []byte) bool {
	t.Helper()
	b = slices.Clip(b) // nothing may read behind it
	before := bytes.Clone(b)
	short, ok := transcode([]byte("before "), b)
	if !ok && string(short) != "before " {
		t.Fatalf("%x: refused, but left %q", b, short)
	}
	for _, f := range []struct {
		name   string
		decode func([]byte) (map[string]any, error)
		app    func(dst, b []byte) ([]byte, error)
	}{{"stored", DecodeStoredRecord, AppendStoredRecordJSON}, {"strict", DecodeCBOR, AppendRecordJSON}} {
		var want []byte
		obj, wantErr := f.decode(b)
		if wantErr == nil {
			want, wantErr = longWay(obj)
		}
		if ok && wantErr != nil {
			t.Fatalf("%s: %x: transcode wrote %q for what is refused: %v", f.name, b, short, wantErr)
		}
		if ok && string(short) != "before "+string(want) {
			t.Fatalf("%s: %x:\n got %q\nwant %q", f.name, b, short, want)
		}
		got, err := f.app([]byte("before "), b)
		// Which of several errors it is depends on the order of a Go map.
		if (err == nil) != (wantErr == nil) {
			t.Fatalf("%s: %x: error %v, want %v", f.name, b, err, wantErr)
		}
		if string(got) != "before "+string(want) {
			t.Fatalf("%s: %x:\n got %q\nwant %q", f.name, b, got, want)
		}
	}
	if !bytes.Equal(before, b) {
		t.Fatalf("%x was changed to %x", before, b)
	}
	return ok
}

func mustCBOR(t testing.TB, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTranscode(t *testing.T) {
	link := cbor.ComputeCID(cbor.CodecDagCBOR, []byte("x"))
	raw := cbor.ComputeCID(cbor.CodecRaw, []byte("y"))
	blob := func(changes ...any) map[string]any {
		m := map[string]any{"$type": "blob", "ref": raw, "mimeType": "image/jpeg", "size": int64(1234)}
		for i := 0; i < len(changes); i += 2 {
			if changes[i+1] == nil {
				delete(m, changes[i].(string))
			} else {
				m[changes[i].(string)] = changes[i+1]
			}
		}
		return m
	}
	nested := func(depth int) any {
		var v any = int64(1)
		for range depth {
			v = []any{v}
		}
		return map[string]any{"v": v}
	}
	for _, c := range []struct {
		name  string
		v     any
		short bool // transcode has to take it, or must not
	}{
		{"post", map[string]any{
			"$type": "app.bsky.feed.post", "text": "hello \"you\"\n\tünï 日本 \u2028\u2029 <b>&</b> \\ \x00\x1f\x7f", "createdAt": "2026-12-17T00:00:00Z",
			"langs": []any{"en", "de"}, "reply": map[string]any{"root": map[string]any{"uri": "at://x", "cid": "bafy"}, "parent": map[string]any{"uri": "at://y", "cid": "bafz"}},
			"facets": []any{map[string]any{"index": map[string]any{"byteStart": int64(0), "byteEnd": int64(5)}, "features": []any{}}},
			"embed":  map[string]any{"$type": "app.bsky.embed.images", "images": []any{map[string]any{"alt": "", "image": blob(), "aspectRatio": map[string]any{"width": int64(4), "height": int64(3)}}}},
		}, true},
		{"empty", map[string]any{}, true},
		{"numbers", map[string]any{"a": int64(0), "b": int64(-1), "c": int64(math.MaxInt64), "d": int64(math.MinInt64), "e": int64(23), "f": int64(24), "g": int64(1 << 33)}, true},
		{"others", map[string]any{"t": true, "f": false, "n": nil, "b": []byte{}, "c": []byte("bytes!"), "l": link, "r": raw}, true},
		{"keys that JSON sorts otherwise", map[string]any{"b": int64(1), "aa": int64(2), "a": int64(3), "": int64(4), "é": int64(5), "\"": int64(6), "zzz": map[string]any{"y": int64(1), "xx": int64(2)}}, true},
		{"float", map[string]any{"a": 1.5}, false},
		{"float that is whole", map[string]any{"a": 2.0}, false},
		{"large float", map[string]any{"a": 1e300}, false},
		{"blob as record", blob(), false},
		{"blob", map[string]any{"b": blob()}, true},
		{"blob with a link object", map[string]any{"b": blob("ref", map[string]any{"$link": raw.String()})}, false},
		{"blob of no size", map[string]any{"b": blob("size", int64(0))}, true},
		{"blob of negative size", map[string]any{"b": blob("size", int64(-1))}, false},
		{"blob with odd media type", map[string]any{"b": blob("mimeType", "a<b>&\"\u2028")}, false},
		{"blob with empty media type", map[string]any{"b": blob("mimeType", "")}, true},
		{"blob with a number for media type", map[string]any{"b": blob("mimeType", int64(1))}, false},
		{"blob without size", map[string]any{"b": blob("size", nil)}, false},
		{"blob with a fifth field", map[string]any{"b": blob("alt", "x")}, false},
		{"not a blob", map[string]any{"b": blob("$type", "blobs")}, false},
		{"old blob", map[string]any{"b": map[string]any{"cid": raw.String(), "mimeType": "image/png"}}, false},
		{"not an old blob", map[string]any{"b": map[string]any{"cid": "x", "mimeType": "image/png"}}, false},
		{"old blob and more", map[string]any{"b": map[string]any{"cid": raw.String(), "mimeType": "image/png", "x": "y"}}, true},
		{"link object", map[string]any{"b": map[string]any{"$link": raw.String()}}, false},
		{"bytes object", map[string]any{"b": map[string]any{"$bytes": "YWI"}}, false},
		{"bytes object with more", map[string]any{"b": map[string]any{"$bytes": "YWI", "x": "y"}}, false},
		{"empty type", map[string]any{"$type": ""}, false},
		{"type is a number", map[string]any{"$type": int64(1)}, false},
		{"not an object", []any{}, false},
		{"null", nil, false},
		{"deep", nested(maxTranscodeDepth - 1), true},
		{"deeper", nested(maxTranscodeDepth), false},
		{"too deep", nested(cbor.MaxDepth + 1), false},
		{"long key", map[string]any{strings.Repeat("k", MaxObjectKeyLen): int64(1)}, true},
		{"key too long", map[string]any{strings.Repeat("k", MaxObjectKeyLen+1): int64(1)}, false},
		{"large", map[string]any{"a": strings.Repeat("x", MaxCBORRecordSize-10)}, true},
		{"too large", map[string]any{"a": strings.Repeat("x", MaxCBORRecordSize)}, false},
		{"long list", map[string]any{"a": make([]any, MaxCBORContainerLen)}, true},
		{"list too long", map[string]any{"a": make([]any, MaxCBORContainerLen+1)}, false},
	} {
		if got := checkTranscode(t, mustCBOR(t, c.v)); got != c.short {
			t.Errorf("%s: transcode took it: %v", c.name, got)
		}
	}

	// What an encoder doesn't write.
	for _, s := range []string{
		"", "\xa1", "\xa1\x61", "\xa1\x61a", "\xa1\x61a\x18\x01", "\xa2\x61b\x01\x61a\x02", "\xa2\x61a\x01\x61a\x02", "\xa1\x01\x02",
		"\xa1\x61a\x01\x00", "\xa1\x61a\x78\x01x", "\xa1\x61a\x78\x19x", "\xa1\x61a\x78", "\xa1\x61a\x62\xff\xff", "\xa1\x61\xff\x01", "\xa1\x61a\x63ab", "\xa1\x61a\x9f\xff", "\xbf\xff", "\xa1\x61a\xf7", "\xa1\x61a\xf8\x20",
		"\xa1\x61a\xf9\x3c\x00", "\xa1\x61a\xc1\x01", "\xa1\x61a\xd8\x2a\x41\x00", "\xa1\x61a\xd8\x2a\x58\x25\x00\x01\x71\x12\x20", "\xa1\x61a\x1b\xff\xff\xff\xff\xff\xff\xff\xff",
		"\xa1\x61a\x3b\xff\xff\xff\xff\xff\xff\xff\xff", "\xa1\x61a\x9a\xff\xff\xff\xff", "\xba\xff\xff\xff\xff", "\xa1\x61a\x5b\x7f\xff\xff\xff\xff\xff\xff\xff",
	} {
		if checkTranscode(t, []byte(s)) {
			t.Errorf("transcode took %x", s)
		}
	}
}

var someText = []string{
	"", "a", "b", "aa", "$type", "text", "cid", "mimeType", "ref", "size", "$link", "$bytes", "blob", "x\ny", "\u2028", "é", "<a&b>", "\x7f", "\"", "\\", "\x00", "\x1f",
	strings.Repeat("longer than any key that is kept ", 3), "app.bsky.feed.post", "image/png", "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku", "日本語 text that is long", "a quote \" in the middle of it", "exactly8", "exactly\n", "\U0001f600\ufffd",
}

func randomValue(r *rand.Rand, depth int) any {
	n := 13
	if depth > 4 {
		n = 8
	}
	switch r.IntN(n) {
	case 0:
		return nil
	case 1:
		return r.IntN(2) == 0
	case 2:
		return int64(r.Uint64()) >> r.IntN(64)
	case 3, 4:
		return someText[r.IntN(len(someText))]
	case 5:
		return bytes.Repeat([]byte{byte(r.Uint32())}, r.IntN(5))
	case 6:
		if r.IntN(2) == 0 {
			return cbor.ComputeCID(cbor.CodecDagCBOR, []byte{byte(r.Uint32())})
		}
		return cbor.ComputeCID(cbor.CodecRaw, []byte{byte(r.Uint32())})
	case 7:
		if r.IntN(8) > 0 {
			return someText[r.IntN(len(someText))]
		}
		return float64(r.IntN(5)) / 2
	case 8, 9:
		a := make([]any, r.IntN(4))
		for i := range a {
			a[i] = randomValue(r, depth+1)
		}
		return a
	case 10:
		return map[string]any{"$type": "blob", "ref": cbor.ComputeCID(cbor.CodecRaw, nil), "mimeType": someText[r.IntN(len(someText))], "size": int64(r.IntN(1000) - 10)}
	}
	return randomObject(r, depth)
}

func randomObject(r *rand.Rand, depth int) map[string]any {
	m := map[string]any{}
	for range r.IntN(6) {
		m[someText[r.IntN(len(someText))]] = randomValue(r, depth+1)
	}
	return m
}

func TestTranscodeRandom(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	n, short := 60000, 0
	for range n {
		b := mustCBOR(t, randomObject(r, 0))
		if r.IntN(4) == 0 {
			b[r.IntN(len(b))] = byte(r.Uint32())
		}
		if checkTranscode(t, b) {
			short++
		}
	}
	if short < n/3 || short > n*3/4 {
		t.Errorf("transcode took %d of %d: the test doesn't try both ways", short, n)
	}
}

// TestTranscodeKeepsKeys checks what a transcoder keeps of records for the next ones.
func TestTranscodeKeepsKeys(t *testing.T) {
	get := func() *transcoder { return &transcoder{} }
	run := func(tr *transcoder, v any) {
		t.Helper()
		b := mustCBOR(t, v)
		want, err := longWay(v)
		if err != nil {
			t.Fatal(err)
		}
		if got, ok := tr.record(nil, b); !ok || string(got) != string(want) {
			t.Fatalf("got %.300s, want %.300s", got, want)
		}
		clear(b) // the memory was only lent
	}
	post := map[string]any{"$type": "x", "text": "y", "createdAt": "z", "reply": map[string]any{"root": "a", "parent": "b"}}

	tr := get()
	run(tr, post)
	kept := tr.known
	if kept != len(post)+2 {
		t.Errorf("%d keys are kept of the first record, want %d", kept, len(post)+2)
	}
	for range 3 {
		run(tr, post)
	}
	if tr.known != kept {
		t.Errorf("%d keys are kept of the same records, want %d", tr.known, kept)
	}

	// Many keys, in one object and in many.
	odd, objects := map[string]any{}, []any{}
	for i := range 3 * maxKnownKeys {
		odd[fmt.Sprintf("%05d", i)] = "a"
		objects = append(objects, map[string]any{fmt.Sprintf("%05d", i): "a", "a": "b"})
	}
	for _, v := range []map[string]any{odd, {"list": objects}, odd} {
		run(tr, v)
		if tr.known > maxKnownKeys {
			t.Fatalf("%d keys are kept, want at most %d", tr.known, maxKnownKeys)
		}
	}
	run(tr, post)
	if tr.known != kept {
		t.Errorf("%d keys are kept after the odd ones, want %d", tr.known, kept)
	}
}

func FuzzTranscode(f *testing.F) {
	r := rand.New(rand.NewPCG(3, 4))
	for range 300 {
		f.Add(mustCBOR(f, randomObject(r, 0)))
	}
	f.Fuzz(func(t *testing.T, b []byte) { checkTranscode(t, b) })
}

func TestAppendJSONString(t *testing.T) {
	for _, s := range append(someText, "\xff", "ok \xc3", "\xed\xa0\x80", strings.Repeat("é\"", 100)) {
		want, err := longWay(s)
		if err != nil {
			t.Fatal(err)
		}
		if got := AppendJSONString([]byte("x"), s); string(got) != "x"+string(want) {
			t.Errorf("%q: got %s, want x%s", s, got, want)
		}
	}
}

func BenchmarkRecordJSON(b *testing.B) {
	post := mustCBOR(b, map[string]any{
		"$type": "app.bsky.feed.post", "text": strings.Repeat("some words ", 12), "createdAt": "2026-12-17T00:00:00.000Z", "langs": []any{"en"},
		"reply": map[string]any{"root": map[string]any{"uri": "at://did:plc:q63ltxnk2xkycj3g7e5h34zn/app.bsky.feed.post/3k2yihcrp6f2c", "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"}, "parent": map[string]any{"uri": "at://did:plc:q63ltxnk2xkycj3g7e5h34zn/app.bsky.feed.post/3k2yihcrp6f2c", "cid": "bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"}},
	})
	b.Run("transcode", func(b *testing.B) {
		b.ReportAllocs()
		var dst []byte
		for b.Loop() {
			dst, _ = AppendStoredRecordJSON(dst[:0], post)
		}
	})
	b.Run("long way", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			obj, _ := DecodeStoredRecord(post)
			longWay(obj)
		}
	})
}
