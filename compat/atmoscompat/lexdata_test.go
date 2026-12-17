package atmoscompat

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/ipfs/go-cid"
	ipldcbor "github.com/ipfs/go-ipld-cbor"
	acbor "github.com/jcalabro/atmos/cbor"
	"github.com/multiformats/go-multihash"

	"github.com/haileyok/cocoon/compat/atmoscompat/legacyrecord"
	"github.com/haileyok/cocoon/internal/lexdata"
)

// norm turns parsed values from either package into one comparable shape.
func norm(v any) any {
	switch x := v.(type) {
	case atdata.CIDLink:
		return "link:" + cid.Cid(x).String()
	case lexdata.CIDLink:
		return "link:" + x.String()
	case atdata.Bytes:
		return "bytes:" + hex.EncodeToString(x)
	case lexdata.Bytes:
		return "bytes:" + hex.EncodeToString(x)
	case atdata.Blob:
		return fmt.Sprintf("blob:%s:%s:%d", cid.Cid(x.Ref), x.MimeType, x.Size)
	case lexdata.Blob:
		return fmt.Sprintf("blob:%s:%s:%d", x.Ref.String(), x.MimeType, x.Size)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = norm(e)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = norm(e)
		}
		return out
	case int64, bool, string, nil, float64:
		return x
	default:
		return fmt.Sprintf("UNEXPECTED %T %v", x, x)
	}
}

func normBlobs[B atdata.Blob | lexdata.Blob](bs []B) []string {
	out := make([]string, len(bs))
	for i, b := range bs {
		out[i] = norm(any(b)).(string)
	}
	return out
}

// assertSameParse checks two parse results agree: same accept/reject, and on
// accept the same values, the same JSON rendering and the same blobs.
func assertSameParse(t *testing.T, what string, in []byte, im map[string]any, ierr error, lm map[string]any, lerr error) {
	t.Helper()
	if (ierr == nil) != (lerr == nil) {
		t.Fatalf("%s accept differs for %x (%q)\n indigo err=%v\n lexdata err=%v", what, in, in, ierr, lerr)
	}
	if ierr != nil {
		return
	}
	if !reflect.DeepEqual(norm(im), norm(lm)) {
		t.Fatalf("%s value differs for %q\n indigo =%#v\n lexdata=%#v", what, in, norm(im), norm(lm))
	}
	ij, err1 := json.Marshal(im)
	lj, err2 := json.Marshal(lm)
	if err1 != nil || err2 != nil || !bytes.Equal(ij, lj) {
		t.Fatalf("%s JSON rendering differs\n indigo =%s (%v)\n lexdata=%s (%v)", what, ij, err1, lj, err2)
	}
	ib := normBlobs(atdata.ExtractBlobs(im))
	lb := normBlobs(lexdata.ExtractBlobs(lm))
	if !sameMultiset(ib, lb) {
		t.Fatalf("%s blobs differ\n indigo =%v\n lexdata=%v", what, ib, lb)
	}
}

func sameMultiset(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]int{}
	for _, s := range a {
		m[s]++
	}
	for _, s := range b {
		m[s]--
	}
	for _, n := range m {
		if n != 0 {
			return false
		}
	}
	return true
}

// assertSameEncode checks EncodeCBOR writes the bytes atdata.MarshalCBOR does.
func assertSameEncode(t *testing.T, im, lm map[string]any) []byte {
	t.Helper()
	ib, ierr := atdata.MarshalCBOR(im)
	lb, lerr := lexdata.EncodeCBOR(lm)
	if ierr != nil || lerr != nil {
		t.Fatalf("encode: indigo err=%v lexdata err=%v", ierr, lerr)
	}
	if !bytes.Equal(ib, lb) {
		t.Fatalf("CBOR differs\n indigo =%x\n lexdata=%x", ib, lb)
	}
	return lb
}

type dmFixture struct {
	Note string          `json:"note"`
	JSON json.RawMessage `json:"json"`
	CBOR string          `json:"cbor_base64"`
	CID  string          `json:"cid"`
}

func loadFixtures(t *testing.T, name string) []dmFixture {
	t.Helper()
	p := filepath.Join(indigoAtdataDir(t), "testdata", name)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var out []dmFixture
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatalf("%s: no fixtures", name)
	}
	return out
}

// TestLexdataIndigoFixtures runs indigo's own data-model fixtures through
// both packages.
func TestLexdataIndigoFixtures(t *testing.T) {
	var accepted, rejected int
	for _, name := range []string{"data-model-valid.json", "data-model-invalid.json", "data-model-fixtures.json"} {
		for _, f := range loadFixtures(t, name) {
			im, ierr := atdata.UnmarshalJSON(f.JSON)
			lm, lerr := lexdata.ParseJSON(f.JSON)
			assertSameParse(t, name+" "+f.Note, f.JSON, im, ierr, lm, lerr)
			if ierr != nil {
				rejected++
				continue
			}
			accepted++
			enc := assertSameEncode(t, im, lm)
			if f.CBOR != "" {
				want, err := base64.RawStdEncoding.DecodeString(f.CBOR)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(enc, want) {
					t.Fatalf("%s: CBOR differs from fixture\n got =%x\n want=%x", f.Note, enc, want)
				}
				c, err := cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256).Sum(enc)
				if err != nil {
					t.Fatal(err)
				}
				if c.String() != f.CID {
					t.Fatalf("%s: CID %s, fixture %s", f.Note, c, f.CID)
				}
			}
			ic, ierr := atdata.UnmarshalCBOR(enc)
			lc, lerr := lexdata.DecodeCBOR(enc)
			assertSameParse(t, "cbor "+f.Note, enc, ic, ierr, lc, lerr)
		}
	}
	if accepted < 5 || rejected < 10 {
		t.Fatalf("fixtures barely exercised: %d accepted, %d rejected", accepted, rejected)
	}
}

func indigoAtdataDir(t *testing.T) string {
	t.Helper()
	dir, err := moduleDir("github.com/bluesky-social/indigo")
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "atproto", "atdata")
}

// TestLexdataEdgeCases covers the parse rules one at a time.
func TestLexdataEdgeCases(t *testing.T) {
	link := dagCID([]byte("x")).String()
	raw := rawCID([]byte("img")).String()
	cases := []string{
		`{}`,
		`[]`,
		`"x"`,
		`null`, // atdata: a nil map, accepted as {}
		`{"a":1.0}`,
		`{"a":1.5}`,
		`{"a":-0.0}`,
		`{"a":1e300}`,
		`{"a":9223372036854775807}`,
		`{"a":-9223372036854775808}`,
		`{"a":18446744073709551615}`,
		`{"$type":""}`,
		`{"$type":null}`,
		`{"$type":1}`,
		`{"$type":"blob"}`,
		`{"a":{"$type":""}}`,
		`{"a":{"$link":"` + link + `"}}`,
		`{"a":{"$link":"` + link + `","b":1}}`,
		`{"a":{"$link":1}}`,
		`{"a":{"$link":"nope"}}`,
		`{"a":{"$link":"QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"}}`,
		`{"a":{"cid":"QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG","mimeType":"image/jpeg"}}`,
		`{"a":{"$type":"blob","ref":{"$link":"QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"},"mimeType":"image/png","size":5}}`,
		`{"a":{"$link":"bafkr4ihkr4ld3m4gqkjf4reryxsy2s5tkbxprqkow6fin2iiyvreuzzab4"}}`,
		`{"a":{"$bytes":"aGVsbG8"}}`,
		`{"a":{"$bytes":"aGVsbG8="}}`,
		`{"a":{"$bytes":""}}`,
		`{"a":{"$bytes":1}}`,
		`{"a":{"$bytes":"aGVsbG8","x":1}}`,
		`{"a":{"$type":"blob","ref":{"$link":"` + raw + `"},"mimeType":"image/png","size":5}}`,
		`{"a":{"$type":"blob","ref":{"$link":"` + raw + `"},"mimeType":"image/png","size":5.0}}`,
		`{"a":{"$type":"blob","ref":{"$link":"` + raw + `"},"mimeType":"image/png","size":5.5}}`,
		`{"a":{"$type":"blob","ref":{"$link":"` + raw + `"},"mimeType":"image/png","size":"5"}}`,
		`{"a":{"$type":"blob","ref":{"$link":"` + raw + `"},"mimeType":1,"size":5}}`,
		`{"a":{"$type":"blob","ref":"` + raw + `","mimeType":"image/png","size":5}}`,
		`{"a":{"$type":"blob","ref":{"$link":"` + raw + `"},"mimeType":"image/png"}}`,
		`{"a":{"$type":"blob","ref":{"$link":"` + raw + `"},"mimeType":"image/png","size":5,"x":1}}`,
		`{"a":{"cid":"` + raw + `","mimeType":"image/jpeg"}}`,
		`{"a":{"cid":"nope","mimeType":"image/jpeg"}}`,
		`{"a":{"cid":"` + raw + `","mimeType":1}}`,
		`{"a":{"cid":"` + raw + `","mimeType":"image/jpeg","x":1}}`,
		`{"a":[{"cid":"` + raw + `","mimeType":"image/jpeg"},{"$type":"blob","ref":{"$link":"` + raw + `"},"mimeType":"a","size":0}]}`,
		`{"` + strings.Repeat("k", lexdata.MaxObjectKeyLen) + `":1}`,
		`{"` + strings.Repeat("k", lexdata.MaxObjectKeyLen+1) + `":1}`,
		`{"a":` + strings.Repeat("[", 40) + strings.Repeat("]", 40) + `}`,
		`{"a":1}{"b":2}`,
		`{"a":1,"a":2}`,
	}
	exotic, unsafe := 0, 0
	for _, c := range cases {
		im, ierr := atdata.UnmarshalJSON([]byte(c))
		lm, lerr := lexdata.ParseJSON([]byte(c))
		if ierr == nil && refusesUnsafeInteger(t, []byte(c), lerr) {
			unsafe++
			continue
		}
		if ierr == nil && lerr != nil && hasExoticLink(im) {
			// Known difference: atdata stored CIDv0/other links in records.
			if !strings.Contains(lerr.Error(), "unsupported CID in record") {
				t.Fatalf("exotic link refused with the wrong error: %v", lerr)
			}
			exotic++
			continue
		}
		assertSameParse(t, "json", []byte(c), im, ierr, lm, lerr)
		if ierr == nil {
			enc := assertSameEncode(t, im, lm)
			ic, ierr := atdata.UnmarshalCBOR(enc)
			lc, lerr := lexdata.DecodeCBOR(enc)
			assertSameParse(t, "cbor", enc, ic, ierr, lc, lerr)
		} else if ierr.Error() != lerr.Error() && !strings.Contains(ierr.Error(), "invalid character") {
			// Error text is user-visible (InvalidRequest messages); keep it.
			t.Errorf("error text differs for %.80s\n indigo =%v\n lexdata=%v", c, ierr, lerr)
		}
	}
	// Known difference: atmos bounds CBOR nesting at cbor.MaxDepth; atdata
	// did not.
	deep := "a16161" + strings.Repeat("81", acbor.MaxDepth) + "80"
	db, _ := hex.DecodeString(deep)
	if _, err := atdata.UnmarshalCBOR(db); err != nil {
		t.Fatalf("atdata now bounds nesting: %v", err)
	}
	if _, err := lexdata.DecodeStoredRecord(db); err == nil || !strings.Contains(err.Error(), "max nesting depth") {
		t.Fatalf("deep CBOR: %v", err)
	}
	if exotic != 4 || unsafe != 1 {
		t.Fatalf("expected 4 exotic-link refusals and 1 unsafe integer, got %d and %d", exotic, unsafe)
	}
}

// refusesUnsafeInteger reports lexdata's one known difference on numbers: it
// refuses a JSON integer above 2^53-1, which atdata rounds to a float64 and
// stores.
func refusesUnsafeInteger(t *testing.T, in []byte, lerr error) bool {
	t.Helper()
	if lerr == nil || !strings.Contains(lerr.Error(), "number is not a safe integer") {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(in))
	d.UseNumber()
	for {
		tok, err := d.Token()
		if err != nil {
			return false
		}
		if n, ok := tok.(json.Number); ok {
			if f, err := n.Float64(); err == nil && math.Abs(f) > 1<<53-1 {
				return true
			}
		}
	}
}

// genJSON builds a random data-model value in its JSON form.
func genJSON(r *rand.Rand, depth int) any {
	n := r.IntN(17)
	if depth > 4 {
		n = r.IntN(9)
	}
	switch n {
	case 0:
		return nil
	case 1:
		return r.IntN(2) == 0
	case 2:
		return json.Number(fmt.Sprint(r.Int64() - r.Int64()))
	case 3:
		return json.Number(fmt.Sprint(r.IntN(200) - 100))
	case 4:
		if r.IntN(4) == 0 {
			return json.Number(fmt.Sprint(r.Float64()*1000 - 500))
		}
		return json.Number([]string{"0", "-0", "1.0", "1e3", "9007199254740993", "-9223372036854775808"}[r.IntN(6)])
	case 5, 6:
		return randString(r)
	case 7:
		b := make([]byte, r.IntN(20))
		for i := range b {
			b[i] = byte(r.IntN(256))
		}
		return map[string]any{"$bytes": base64.RawStdEncoding.EncodeToString(b)}
	case 8:
		return map[string]any{"$link": dagCID([]byte(fmt.Sprint(r.Int()))).String()}
	case 9:
		return map[string]any{"$type": "blob", "ref": map[string]any{"$link": rawCID([]byte(fmt.Sprint(r.Int()))).String()}, "mimeType": randString(r), "size": r.IntN(1 << 20)}
	case 10:
		return map[string]any{"cid": rawCID([]byte(fmt.Sprint(r.Int()))).String(), "mimeType": randString(r)}
	case 11, 12, 13:
		arr := make([]any, r.IntN(5))
		for i := range arr {
			arr[i] = genJSON(r, depth+1)
		}
		return arr
	default:
		m := map[string]any{}
		if r.IntN(3) == 0 {
			m["$type"] = []any{"app.bsky.feed.post", "x.y.z", "", 7}[r.IntN(4)]
		}
		for range r.IntN(6) {
			m[randString(r)] = genJSON(r, depth+1)
		}
		return m
	}
}

func randString(r *rand.Rand) string {
	alpha := []string{"a", "b", "$type", "$link", "$bytes", "cid", "mimeType", "size", "ref", "é", "🙂", "\x00", "text"}
	var sb strings.Builder
	for range r.IntN(3) + 1 {
		sb.WriteString(alpha[r.IntN(len(alpha))])
	}
	return sb.String()
}

// TestLexdataRandomParity builds random records, then compares parsing from
// JSON, CBOR encoding and decoding that CBOR again.
func TestLexdataRandomParity(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	var accepted, rejected, unsafe int
	for range trials(20000, testing.Short()) {
		top := genJSON(r, 0)
		if r.IntN(10) > 0 {
			if _, ok := top.(map[string]any); !ok {
				top = map[string]any{"$type": "x.y.z", "v": top}
			}
		}
		in, err := json.Marshal(top)
		if err != nil {
			t.Fatal(err)
		}
		im, ierr := atdata.UnmarshalJSON(in)
		lm, lerr := lexdata.ParseJSON(in)
		if ierr == nil && refusesUnsafeInteger(t, in, lerr) {
			unsafe++
			continue
		}
		assertSameParse(t, "json", in, im, ierr, lm, lerr)
		if ierr != nil {
			// Error text is not compared here: with several bad fields,
			// which one is reported depends on map iteration order.
			rejected++
			continue
		}
		accepted++
		enc := assertSameEncode(t, im, lm)
		ic, ierr := atdata.UnmarshalCBOR(enc)
		lc, lerr := lexdata.DecodeCBOR(enc)
		assertSameParse(t, "cbor", enc, ic, ierr, lc, lerr)
		sc, serr := lexdata.DecodeStoredRecord(enc)
		assertSameParse(t, "stored", enc, ic, ierr, sc, serr)
	}
	t.Logf("%d accepted, %d rejected, %d refused only here for an unsafe integer", accepted, rejected, unsafe)
	if accepted < trials(20000, testing.Short())/4 || rejected < trials(20000, testing.Short())/20 {
		t.Fatalf("generator is lopsided: %d accepted, %d rejected", accepted, rejected)
	}
}

// exoticOrNonCanonical says why lexdata may refuse CBOR that atdata (or
// cocoon's old reader) accepted: the old reader's own re-encoding differs from
// the input (non-canonical: unsorted keys, long ints, undefined, indefinite
// lengths, float16/32), or a link is not a CIDv1 SHA-256 dag-cbor/raw CID.
// Strict DAG-CBOR is the decision for Step 3, so these are the only allowed
// differences.
func exoticOrNonCanonical(in []byte, accepted map[string]any) bool {
	return !rawCanonical(in) || hasExoticLink(accepted) || hasInvalidUTF8(accepted)
}

// rawCanonical decodes with go-ipld-cbor into plain values (no atproto
// parsing, so legacy blobs and a top-level null stay as written) and
// re-encodes; canonical input comes back byte for byte.
func rawCanonical(in []byte) bool {
	var v any
	if err := ipldcbor.DecodeInto(in, &v); err != nil {
		return false
	}
	re, err := ipldcbor.DumpObject(v)
	return err == nil && bytes.Equal(re, in)
}

// hasInvalidUTF8: go-ipld-cbor does not check UTF-8 in text strings or keys;
// DAG-CBOR requires it and atmos enforces it.
func hasInvalidUTF8(v any) bool {
	switch x := v.(type) {
	case string:
		return !utf8.ValidString(x)
	case atdata.Blob:
		return !utf8.ValidString(x.MimeType)
	case []any:
		for _, e := range x {
			if hasInvalidUTF8(e) {
				return true
			}
		}
	case map[string]any:
		for k, e := range x {
			if !utf8.ValidString(k) || hasInvalidUTF8(e) {
				return true
			}
		}
	}
	return false
}

func hasExoticLink(v any) bool {
	check := func(c cid.Cid) bool {
		p := c.Prefix()
		return p.Version != 1 || p.MhType != multihash.SHA2_256 || (p.Codec != cid.DagCBOR && p.Codec != cid.Raw)
	}
	switch x := v.(type) {
	case atdata.CIDLink:
		return check(cid.Cid(x))
	case atdata.Blob:
		return check(cid.Cid(x.Ref))
	case []any:
		for _, e := range x {
			if hasExoticLink(e) {
				return true
			}
		}
	case map[string]any:
		for _, e := range x {
			if hasExoticLink(e) {
				return true
			}
		}
	}
	return false
}

// TestLexdataMutatedCBOR flips, inserts and drops bytes in valid records and
// compares DecodeCBOR with atdata.UnmarshalCBOR and DecodeStoredRecord with
// the reader it replaces (legacyrecord). lexdata must never accept something
// the old reader refused, and every input both accept must decode the same.
func TestLexdataMutatedCBOR(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	var seeds [][]byte
	for len(seeds) < 300 {
		top := genJSON(r, 0)
		m, ok := top.(map[string]any)
		if !ok {
			m = map[string]any{"$type": "x.y.z", "v": top}
		}
		in, _ := json.Marshal(m)
		im, err := atdata.UnmarshalJSON(in)
		if err != nil {
			continue
		}
		enc, err := atdata.MarshalCBOR(im)
		if err != nil {
			t.Fatal(err)
		}
		seeds = append(seeds, enc)
	}
	// Hand-made non-canonical and float encodings, from TestStoredRecordLeniency.
	for _, h := range []string{
		"a2616601" + "6524747970656178",
		"a26166fb3ff8000000000000" + "6524747970656178",
		"a26166fa3fc00000" + "6524747970656178",
		"a26166f93e00" + "6524747970656178",
		"a26524747970656178616601",
		"a261661801" + "6524747970656178",
		"a26166f7" + "6524747970656178",
		"a261669f01ff" + "6524747970656178",
		"a26166d82a582300" + "1220" + strings.Repeat("00", 32) + "6524747970656178",
		"a26166d82a582500" + "0171" + "1e20" + strings.Repeat("00", 32) + "6524747970656178",
		"a26166fb7ff8000000000000" + "6524747970656178", // NaN
		"a26166fb7ff0000000000000" + "6524747970656178", // +Inf
		"a26166fb43e0000000000000" + "6524747970656178", // 2^63
	} {
		b, _ := hex.DecodeString(h)
		seeds = append(seeds, b)
	}

	for _, f := range oldEncodings(t) {
		seeds = append(seeds, f.raw)
	}

	var both, lexOnlyReject, mutated, scanBlobs, plainPairs int
	for i := range trials(60000, testing.Short()) {
		in := bytes.Clone(seeds[i%len(seeds)])
		if i >= len(seeds) {
			mutated++
			for range r.IntN(3) + 1 {
				switch k := r.IntN(4); {
				case k == 0 && len(in) > 0:
					in[r.IntN(len(in))] = byte(r.IntN(256))
				case k == 1 && len(in) > 0:
					in[r.IntN(len(in))] ^= 1 << r.IntN(8)
				case k == 2:
					p := r.IntN(len(in) + 1)
					in = append(in[:p], append([]byte{byte(r.IntN(256))}, in[p:]...)...)
				case len(in) > 1:
					p := r.IntN(len(in))
					in = append(in[:p], in[p+1:]...)
				}
			}
		}

		im, ierr := atdata.UnmarshalCBOR(in)
		lm, lerr := lexdata.DecodeCBOR(in)
		switch {
		case ierr == nil && lerr == nil:
			both++
			assertSameParse(t, "cbor", in, im, ierr, lm, lerr)
		case lerr == nil:
			t.Fatalf("lexdata.DecodeCBOR accepts what atdata refuses: %x (%v)", in, ierr)
		case ierr == nil:
			// Known difference: atmos bounds nesting (TestLexdataEdgeCases).
			deep := strings.Contains(lerr.Error(), "max nesting depth")
			if !deep && !exoticOrNonCanonical(in, im) {
				t.Fatalf("lexdata.DecodeCBOR refuses canonical CBOR atdata accepts: %x: %v", in, lerr)
			}
			lexOnlyReject++
		}

		cm, cerr := legacyrecord.Unmarshal(in)
		sm, serr := lexdata.DecodeStoredRecord(in)
		// Blob accounting for stored values: whenever the old reader read
		// a value, the structural scan finds exactly its blobs.
		lr, lerr := lexdata.LegacyBlobRefs(in)
		if cerr == nil {
			if lerr != nil {
				t.Fatalf("LegacyBlobRefs fails on a value the old reader read: %x: %v", in, lerr)
			}
			var want, got []string
			for _, b := range atdata.ExtractBlobs(cm) {
				want = append(want, cid.Cid(b.Ref).String()+"/"+hex.EncodeToString(cid.Cid(b.Ref).Bytes()))
			}
			for _, c := range lr {
				got = append(got, c.String()+"/"+hex.EncodeToString(c.Bytes()))
			}
			if !sameMultiset(want, got) {
				t.Fatalf("LegacyBlobRefs differs for %x\n old=%v\n new=%v", in, want, got)
			}
			if len(want) > 0 {
				scanBlobs++
			}
		}
		switch {
		case cerr == nil && serr == nil:
			if !reflect.DeepEqual(norm(cm), norm(sm)) {
				t.Fatalf("stored decode differs for %x\n old=%#v\n new=%#v", in, norm(cm), norm(sm))
			}
			cj, err1 := json.Marshal(cm)
			sj, err2 := json.Marshal(sm)
			if err1 != nil || err2 != nil || !bytes.Equal(cj, sj) {
				t.Fatalf("stored JSON differs for %x\n old=%s (%v)\n new=%s (%v)", in, cj, err1, sj, err2)
			}
		case serr == nil && hasPlainCidPair(sm):
			plainPairs++
		case serr == nil:
			t.Fatalf("DecodeStoredRecord accepts what the old reader refuses: %x (%v)", in, cerr)
		case cerr == nil:
			deep := strings.Contains(serr.Error(), "max nesting depth")
			if !deep && !storedRefusalAllowed(in, cm) {
				t.Fatalf("DecodeStoredRecord refuses a record the old reader accepted: %x: %v", in, serr)
			}
		}
	}
	t.Logf("%d inputs (%d mutated): both accept %d, lexdata-only refusal %d, scans with blobs %d, {cid, mimeType} objects read only now %d", trials(60000, testing.Short()), mutated, both, lexOnlyReject, scanBlobs, plainPairs)
	if both < 300 || lexOnlyReject == 0 || scanBlobs < 100 {
		t.Fatalf("corpus too thin: both=%d lexOnlyReject=%d", both, lexOnlyReject)
	}
}

// hasPlainCidPair finds an object {"cid", "mimeType"} that is not a legacy
// blob (the cid is no CID, or the mimeType no string). The old reader refused
// the whole record; the reference stores it as an ordinary object, and so
// does cocoon now.
func hasPlainCidPair(v any) bool {
	switch x := v.(type) {
	case []any:
		return slices.ContainsFunc(x, hasPlainCidPair)
	case map[string]any:
		_, cid := x["cid"]
		_, mime := x["mimeType"]
		if len(x) == 2 && cid && mime {
			return true
		}
		for _, e := range x {
			if hasPlainCidPair(e) {
				return true
			}
		}
	}
	return false
}

// storedRefusalAllowed: cocoon's old reader kept floats, so its output may
// not re-encode through atdata. Re-encode with lexdata instead (which writes
// float64) and compare; anything else must be an exotic link.
func storedRefusalAllowed(in []byte, old map[string]any) bool {
	return !rawCanonical(in) || hasExoticLink(old) || hasInvalidUTF8(old)
}

// TestLexdataFloatPolicy pins the #62 decision: floats are refused on new
// writes (ParseJSON, DecodeCBOR) and kept when a stored or imported record
// holds them (DecodeStoredRecord), and survive a re-encode byte for byte.
func TestLexdataFloatPolicy(t *testing.T) {
	// blue.skymap.geo.feature-shaped record from issue #62.
	rec := map[string]any{
		"$type":    "blue.skymap.geo.feature",
		"geometry": map[string]any{"type": "Point", "coordinates": []any{139.745433, 35.628153}},
		"n":        int64(3),
	}
	enc, err := acbor.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lexdata.DecodeCBOR(enc); err == nil || !strings.Contains(err.Error(), "number is not a safe integer: 139.745433") {
		t.Fatalf("DecodeCBOR: %v", err)
	}
	j, _ := json.Marshal(rec)
	if _, err := lexdata.ParseJSON(j); err == nil {
		t.Fatal("ParseJSON accepted a float")
	}
	m, err := lexdata.DecodeStoredRecord(enc)
	if err != nil {
		t.Fatal(err)
	}
	coords := m["geometry"].(map[string]any)["coordinates"].([]any)
	if coords[0] != 139.745433 || coords[1] != 35.628153 || m["n"] != int64(3) {
		t.Fatalf("stored decode: %#v", m)
	}
	re, err := lexdata.EncodeCBOR(m)
	if err != nil || !bytes.Equal(re, enc) {
		t.Fatalf("re-encode differs: %x vs %x (%v)", re, enc, err)
	}
	old, err := legacyrecord.Unmarshal(enc)
	if err != nil {
		t.Fatal(err)
	}
	oj, _ := json.Marshal(old)
	nj, _ := json.Marshal(m)
	if !bytes.Equal(oj, nj) {
		t.Fatalf("JSON rendering differs: %s vs %s", oj, nj)
	}
	for _, f := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		b, _ := hex.DecodeString("a16166fb" + fmt.Sprintf("%016x", math.Float64bits(f)))
		if _, err := lexdata.DecodeStoredRecord(b); err == nil {
			t.Fatalf("DecodeStoredRecord accepted %v", f)
		}
	}
}

// moduleDir returns the on-disk directory of a module in the build list.
func moduleDir(path string) (string, error) {
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", path).Output()
	if err != nil {
		return "", fmt.Errorf("go list -m %s: %w", path, err)
	}
	dir := strings.TrimSpace(string(out))
	if dir == "" {
		return "", fmt.Errorf("module %s has no directory (not downloaded?)", path)
	}
	return dir, nil
}

// TestRefusalExcuses checks the helpers that excuse lexdata-only refusals do
// not excuse canonical records, including ones with links, bytes, blobs,
// legacy blobs or a top-level null.
func TestRefusalExcuses(t *testing.T) {
	link := dagCID([]byte("x")).String()
	raw := rawCID([]byte("img")).String()
	for _, j := range []string{
		`{"$type":"x.y.z","l":{"$link":"` + link + `"},"b":{"$bytes":"aGk"},"blob":{"$type":"blob","ref":{"$link":"` + raw + `"},"mimeType":"a","size":1}}`,
	} {
		m, err := atdata.UnmarshalJSON([]byte(j))
		if err != nil {
			t.Fatal(err)
		}
		enc, err := atdata.MarshalCBOR(m)
		if err != nil {
			t.Fatal(err)
		}
		old, err := legacyrecord.Unmarshal(enc)
		if err != nil {
			t.Fatal(err)
		}
		if exoticOrNonCanonical(enc, m) || storedRefusalAllowed(enc, old) {
			t.Fatalf("canonical record excused: %s", j)
		}
	}
	// Legacy blob as stored by other implementations, and a top-level null.
	for _, h := range []string{
		"a1616ca263636964" + "78" + fmt.Sprintf("%02x", len(raw)) + hex.EncodeToString([]byte(raw)) + "686d696d65547970656161",
		"f6",
	} {
		b, _ := hex.DecodeString(h)
		if !rawCanonical(b) {
			t.Fatalf("%s judged non-canonical", h)
		}
		im, ierr := atdata.UnmarshalCBOR(b)
		lm, lerr := lexdata.DecodeStoredRecord(b)
		assertSameParse(t, "canonical", b, im, ierr, lm, lerr)
	}
	// And a non-canonical one is caught.
	b, _ := hex.DecodeString("a26524747970656178616601")
	if rawCanonical(b) {
		t.Fatal("unsorted keys judged canonical")
	}
}

type oldEncoding struct {
	name  string
	raw   []byte
	blobs []cid.Cid
}

// oldEncodings are values an older cocoon stored that the strict reader
// refuses: CIDv0 links and blob refs (indigo accepted them from clients), a
// legacy {cid, mimeType} blob kept as imported, and a float32 beside a blob
// (accepted by the old import fallback).
func oldEncodings(t *testing.T) []oldEncoding {
	t.Helper()
	v0, _ := cid.Decode("QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG")
	img := rawCID([]byte("img"))
	dump := func(m map[string]any) []byte {
		b, err := ipldcbor.DumpObject(m)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	text := func(s string) string {
		if len(s) >= 24 {
			t.Fatal("short strings only")
		}
		return fmt.Sprintf("%02x", 0x60+len(s)) + hex.EncodeToString([]byte(s))
	}
	link := "d82a" + fmt.Sprintf("58%02x00", len(img.Bytes())+1) + hex.EncodeToString(img.Bytes())
	f32, err := hex.DecodeString("a3" +
		text("b") + "a4" + text("ref") + link + text("size") + "01" + text("$type") + text("blob") + text("mimeType") + text("a") +
		text("f") + "fa3fc00000" +
		text("$type") + text("x.y.z"))
	if err != nil {
		t.Fatal(err)
	}
	// A legacy blob whose cid is a link, then raw CID bytes, beside a float32
	// (only the old import fallback read these).
	legacyWith := func(cidHex string) []byte {
		b, err := hex.DecodeString("a2" + text("b") + "a2" + text("cid") + cidHex + text("mimeType") + text("a") + text("f") + "fa3fc00000")
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	rawBytes := fmt.Sprintf("58%02x", len(img.Bytes())) + hex.EncodeToString(img.Bytes())
	// 400 nested maps (deeper than lexdata lets atmos read) with a blob at the bottom.
	deep := strings.Repeat("a1"+text("d"), 400) + "a4" + text("ref") + link + text("size") + "01" + text("$type") + text("blob") + text("mimeType") + text("a")
	deepRaw, err := hex.DecodeString(deep)
	if err != nil {
		t.Fatal(err)
	}
	return []oldEncoding{
		{"legacy-blob-link-cid", legacyWith(link), []cid.Cid{img}},
		{"legacy-blob-bytes-cid", legacyWith(rawBytes), []cid.Cid{img}},
		{"depth-400", deepRaw, []cid.Cid{img}},
		{"cidv0-link-and-ref", dump(map[string]any{"$type": "x.y.z", "l": v0, "b": map[string]any{"$type": "blob", "ref": v0, "mimeType": "a", "size": 1}}), []cid.Cid{v0}},
		{"legacy-blobs", dump(map[string]any{"$type": "x.y.z", "old": map[string]any{"cid": img.String(), "mimeType": "image/png"}, "n": []any{map[string]any{"cid": v0.String(), "mimeType": "b"}}}), []cid.Cid{img, v0}},
		{"float32-beside-blob", f32, []cid.Cid{img}},
	}
}

// TestLegacyBlobRefsOldEncodings pins the scan on each old encoding: the
// strict reader refuses it, the old reader read it, and the scan finds the
// same blobs the old code counted.
func TestLegacyBlobRefsOldEncodings(t *testing.T) {
	for _, f := range oldEncodings(t) {
		t.Run(f.name, func(t *testing.T) {
			old, err := legacyrecord.Unmarshal(f.raw)
			if err != nil {
				t.Fatalf("old reader refuses the fixture: %v", err)
			}
			if f.name != "legacy-blobs" {
				if _, err := lexdata.DecodeStoredRecord(f.raw); err == nil {
					t.Fatal("strict reader reads the fixture; it tests nothing")
				}
			}
			var want, got, fixture []string
			for _, b := range atdata.ExtractBlobs(old) {
				want = append(want, cid.Cid(b.Ref).String()+"/"+hex.EncodeToString(cid.Cid(b.Ref).Bytes()))
			}
			refs, err := lexdata.LegacyBlobRefs(f.raw)
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range refs {
				got = append(got, c.String()+"/"+hex.EncodeToString(c.Bytes()))
			}
			for _, c := range f.blobs {
				fixture = append(fixture, c.String()+"/"+hex.EncodeToString(c.Bytes()))
			}
			if !sameMultiset(want, got) || !sameMultiset(want, fixture) {
				t.Fatalf("blobs: old code %v, scan %v, fixture %v", want, got, fixture)
			}
		})
	}
}

// TestLegacyBlobRefsRefusesNonRecords: values the old reader could not read
// as a record stay errors (they keep failing startup and writes, as before).
func TestLegacyBlobRefsRefusesNonRecords(t *testing.T) {
	for _, h := range []string{"ff", "01deadbeef", "6161", "80", "81a0", "d82a4100", ""} {
		b, _ := hex.DecodeString(h)
		if _, err := legacyrecord.Unmarshal(b); err == nil {
			t.Fatalf("%s: old reader accepts it; pick another case", h)
		}
		if _, err := lexdata.LegacyBlobRefs(b); err == nil {
			t.Errorf("%s: LegacyBlobRefs accepts a non-record", h)
		}
	}
	// A top-level null was an empty record to the old reader.
	if refs, err := lexdata.LegacyBlobRefs([]byte{0xf6}); err != nil || len(refs) != 0 {
		t.Fatalf("null: %v %v", refs, err)
	}
}

// genOld builds a random record of the kinds an older cocoon could have
// stored: blobs with CIDv0/v1 refs, legacy blobs whose cid is a string, a
// link or raw bytes, $link/$bytes maps, floats, deep nesting.
func genOld(r *rand.Rand, depth int) any {
	v0, _ := cid.Decode("QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG")
	pickCID := func() cid.Cid {
		if r.IntN(3) == 0 {
			return v0
		}
		return rawCID([]byte(fmt.Sprint(r.IntN(50))))
	}
	if depth > 6 {
		return int64(r.IntN(10))
	}
	switch r.IntN(12) {
	case 0:
		return map[string]any{"$type": "blob", "ref": pickCID(), "mimeType": "a", "size": int64(r.IntN(9))}
	case 1:
		c := pickCID()
		var v any = c.String()
		switch r.IntN(3) {
		case 1:
			v = c
		case 2:
			v = c.Bytes()
		}
		return map[string]any{"cid": v, "mimeType": "b"}
	case 2:
		return map[string]any{"$link": pickCID().String()}
	case 3:
		return map[string]any{"$bytes": "aGk"}
	case 4:
		return r.Float64()
	case 5:
		return pickCID()
	case 6, 7:
		n := r.IntN(4)
		out := make([]any, n)
		for i := range out {
			out[i] = genOld(r, depth+1)
		}
		return out
	case 8, 9, 10:
		m := map[string]any{}
		for range r.IntN(4) {
			m[[]string{"a", "b", "img", "$type", "ref", "cid"}[r.IntN(6)]] = genOld(r, depth+1)
		}
		return m
	default:
		return "s"
	}
}

// TestLegacyBlobRefsRandom: on random old-style records and corruptions of
// them, whenever the old reader reads a value, the scan finds exactly the
// blobs the old code counted.
func TestLegacyBlobRefsRandom(t *testing.T) {
	r := rand.New(rand.NewPCG(11, 12))
	var compared, withBlobs int
	for range trials(100000, testing.Short()) {
		top := map[string]any{"$type": "x.y.z", "v": genOld(r, 0)}
		in, err := ipldcbor.DumpObject(top)
		if err != nil {
			continue
		}
		if r.IntN(3) == 0 && len(in) > 0 {
			in[r.IntN(len(in))] ^= 1 << r.IntN(8)
		}
		old, oerr := legacyrecord.Unmarshal(in)
		if oerr != nil {
			continue
		}
		refs, err := lexdata.LegacyBlobRefs(in)
		if err != nil {
			t.Fatalf("scan fails on a value the old reader read: %x: %v", in, err)
		}
		var want, got []string
		for _, b := range atdata.ExtractBlobs(old) {
			want = append(want, cid.Cid(b.Ref).String()+"/"+hex.EncodeToString(cid.Cid(b.Ref).Bytes()))
		}
		for _, c := range refs {
			got = append(got, c.String()+"/"+hex.EncodeToString(c.Bytes()))
		}
		if !sameMultiset(want, got) {
			t.Fatalf("scan differs for %x\n old=%v\n new=%v", in, want, got)
		}
		compared++
		if len(want) > 0 {
			withBlobs++
		}
	}
	t.Logf("compared %d values, %d with blobs", compared, withBlobs)
	if compared < trials(100000, testing.Short())/10 || withBlobs < compared/10 {
		t.Fatalf("corpus too thin: compared=%d withBlobs=%d", compared, withBlobs)
	}
}
