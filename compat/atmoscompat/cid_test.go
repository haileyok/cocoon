package atmoscompat

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/ipfs/go-cid"
	acbor "github.com/jcalabro/atmos/cbor"
	mbase "github.com/multiformats/go-multibase"
	mh "github.com/multiformats/go-multihash"

	"github.com/haileyok/cocoon/compat/ipfscompat"
	"github.com/haileyok/cocoon/internal/cidutil"
)

// atmosRepresentable is the excuse for a CID go-cid accepts and atmos does
// not: anything but CIDv1, sha2-256 with a 32-byte digest, dag-cbor or raw.
func atmosRepresentable(c cid.Cid) bool {
	p := c.Prefix()
	return p.Version == 1 && p.MhType == mh.SHA2_256 && p.MhLength == 32 && (p.Codec == cid.DagCBOR || p.Codec == cid.Raw)
}

// cidCorpus builds CID strings and byte forms: the repo's own fixture CIDs,
// computed CIDs over several codecs and hashes, CIDv0, every multibase
// go-multibase knows, and seeded mutations of all of them.
func cidCorpus(t *testing.T, perSeed int) (strs []string, raws [][]byte) {
	t.Helper()
	seen := map[string]bool{}
	addS := func(s string) {
		if !seen["s:"+s] {
			seen["s:"+s] = true
			strs = append(strs, s)
		}
	}
	addB := func(b []byte) {
		if !seen["b:"+string(b)] {
			seen["b:"+string(b)] = true
			raws = append(raws, append([]byte(nil), b...))
		}
	}

	// Fixture CIDs: every b-prefixed base32 CID-looking string in the repo's
	// test data and the syntax seeds.
	re := regexp.MustCompile(`\bba[fy][a-z2-7]{40,}\b|\bQm[1-9A-HJ-NP-Za-km-z]{44}\b`)
	for _, glob := range []string{"../../space/testdata/*.json", "../../server/*_test.go", "testdata/syntax/*/cid_*.txt"} {
		files, _ := filepath.Glob(glob)
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range re.FindAllString(string(b), -1) {
				addS(m)
			}
		}
	}
	for _, s := range readSeeds(t, "cid") {
		addS(s)
	}
	fixtures := len(strs)
	if fixtures < 20 {
		t.Fatalf("only %d fixture CIDs found", fixtures)
	}

	r := rand.New(rand.NewSource(4))
	var seeds []cid.Cid
	codecs := []uint64{cid.Raw, cid.DagCBOR, cid.DagProtobuf, cid.DagJSON, cid.Libp2pKey, 0x0200}
	hashes := []uint64{mh.SHA2_256, mh.SHA2_512, mh.SHA3_256, mh.BLAKE2B_MIN + 31, mh.IDENTITY}
	for i := range 40 {
		data := make([]byte, 1+r.Intn(64))
		r.Read(data)
		for _, codec := range codecs {
			for _, h := range hashes {
				c, err := cid.V1Builder{Codec: codec, MhType: h}.Sum(data)
				if err != nil {
					t.Fatal(err)
				}
				seeds = append(seeds, c)
			}
		}
		v0, err := cid.V0Builder{}.Sum(data)
		if err != nil {
			t.Fatal(err)
		}
		seeds = append(seeds, v0)
		// A truncated sha2-256 digest: well-formed, but not 32 bytes.
		short, err := mh.Sum(data, mh.SHA2_256, 20)
		if err != nil {
			t.Fatal(err)
		}
		seeds = append(seeds, cid.NewCidV1(cid.DagCBOR, short))
		_ = i
	}
	// Multihash length edges: digest lengths around 2^31 (go-multihash's
	// "digest too long" bound) and an over-long varint.
	for _, l := range []uint64{1<<31 - 2, 1<<31 - 1, 1 << 31, 1<<31 + 1, 1 << 40} {
		h := binary.AppendUvarint([]byte{0x12}, l)
		addB(append([]byte{0x01, 0x71}, append(h, make([]byte, 32)...)...))
		if l < 1<<31 {
			addB(append(h, make([]byte, 32)...))
		}
	}
	addB(append([]byte{0x01, 0x71, 0x12}, bytes.Repeat([]byte{0xff}, 10)...))
	addB(append([]byte{0x01, 0x71}, bytes.Repeat([]byte{0x80}, 9)...))
	for _, s := range strs[:fixtures] {
		if c, err := cid.Decode(s); err == nil {
			seeds = append(seeds, c)
		}
	}
	encs := []mbase.Encoding{mbase.Base32, mbase.Base32Upper, mbase.Base32pad, mbase.Base32hex, mbase.Base58BTC, mbase.Base58Flickr,
		mbase.Base36, mbase.Base16, mbase.Base16Upper, mbase.Base64, mbase.Base64url, mbase.Base64pad, mbase.Base2, mbase.Base8, mbase.Base10}
	for _, c := range seeds {
		if b := c.Bytes(); c.Version() == 1 && len(b) > 2 && b[0] == 0x01 && b[1] < 0x80 {
			// Non-minimal varints for the version and the codec, which go-cid
			// refuses.
			addB(append([]byte{0x81, 0x00}, b[1:]...))
			addB(append([]byte{0x01, b[1] | 0x80, 0x00}, b[2:]...))
			for _, enc := range []mbase.Encoding{mbase.Base32, mbase.Base58BTC} {
				for _, nb := range [][]byte{append([]byte{0x81, 0x00}, b[1:]...), append([]byte{0x01, b[1] | 0x80, 0x00}, b[2:]...)} {
					if s, err := mbase.Encode(enc, nb); err == nil {
						addS(s)
					}
				}
			}
		}
		addS(c.String())
		addS("/ipfs/" + c.String())
		addB(c.Bytes())
		for _, enc := range encs {
			s, err := c.StringOfBase(enc)
			if err == nil {
				addS(s)
			}
		}
	}

	// Mutations of strings and bytes.
	base := append([]string(nil), strs...)
	for _, s := range base {
		for range perSeed {
			addS(mutate(r, s))
		}
	}
	baseB := append([][]byte(nil), raws...)
	for _, b := range baseB {
		for range perSeed {
			m := append([]byte(nil), b...)
			switch op := r.Intn(5); {
			case op == 0 && len(m) > 0:
				m[r.Intn(len(m))] ^= byte(1 + r.Intn(255))
			case op == 1 && len(m) > 0:
				m = m[:r.Intn(len(m))]
			case op == 2:
				m = append(m, byte(r.Intn(256)))
			case op == 3 && len(m) > 4:
				// Non-minimal varint for the version or codec.
				i := r.Intn(2)
				m = append(m[:i+1:i+1], append([]byte{0x80, 0x00}, m[i+1:]...)...)
			default:
				m = append([]byte{byte(r.Intn(256))}, m...)
			}
			addB(m)
		}
	}
	return strs, raws
}

// checkCID compares one cidutil result with go-cid's.
func checkCID(in string, g cid.Cid, gerr error, c acbor.CID, cerr error, k cidutil.Key, kerr error) string {
	switch {
	case gerr != nil:
		if cerr == nil || cidutil.IsUnsupported(cerr) || kerr == nil {
			return "go-cid rejects, cocoon accepts: " + quote(in)
		}
		// cidutil copies go-cid's and go-multihash's parse errors; only the
		// number of "invalid cid: " prefixes differs.
		if coreCIDError(cerr) != coreCIDError(gerr) || coreCIDError(kerr) != coreCIDError(gerr) {
			return "error text differs: " + quote(in) + ": " + cerr.Error() + " vs " + gerr.Error()
		}
		return ""
	case kerr != nil:
		return "go-cid accepts, cocoon key rejects: " + quote(in) + ": " + kerr.Error()
	case !bytes.Equal(k.Bytes(), g.Bytes()) || k.String() != g.String():
		return "key differs: " + quote(in) + ": " + k.String() + " vs " + g.String()
	case cerr == nil:
		if !atmosRepresentable(g) || !bytes.Equal(c.Bytes(), g.Bytes()) || c.String() != g.String() {
			return "CID differs: " + quote(in) + ": " + c.String() + " vs " + g.String()
		}
		return ""
	default:
		var u *cidutil.UnsupportedError
		if !errors.As(cerr, &u) {
			return "go-cid accepts, cocoon rejects as invalid: " + quote(in) + ": " + cerr.Error()
		}
		// The excuse: atmos cannot represent it, and the unsupported error
		// still carries the CID exactly.
		if atmosRepresentable(g) || !bytes.Equal(u.Raw, g.Bytes()) || u.String() != g.String() {
			return "unexcused refusal: " + quote(in)
		}
		p := g.Prefix()
		if u.Version != p.Version || u.Codec != p.Codec || u.HashCode != p.MhType || u.HashLen != p.MhLength {
			return fmt.Sprintf("unsupported error fields differ: %s: %+v vs %+v", quote(in), *u, p)
		}
		return ""
	}
}

func coreCIDError(err error) string {
	s := err.Error()
	for strings.HasPrefix(s, "invalid cid: ") {
		s = strings.TrimPrefix(s, "invalid cid: ")
	}
	return s
}

// TestCIDParseParity requires cidutil to accept exactly what go-cid accepted
// (Decode, Parse and Cast), with identical bytes and text for everything
// atmos can represent, and an UnsupportedError carrying the same bytes and
// text for the rest. atmos's own parsers must never accept what go-cid
// rejects.
func TestCIDParseParity(t *testing.T) {
	strs, raws := cidCorpus(t, trials(40, testing.Short()))
	var diffs []string
	note := func(d string) {
		if d != "" {
			diffs = append(diffs, d)
		}
	}
	accepted, unsupported := 0, 0
	for _, s := range strs {
		g, gerr := cid.Decode(s)
		c, cerr := cidutil.Decode(s)
		k, kerr := cidutil.DecodeKey(s)
		note(checkCID(s, g, gerr, c, cerr, k, kerr))
		if gerr == nil {
			accepted++
			if cidutil.IsUnsupported(cerr) {
				unsupported++
			}
		}

		g, gerr = cid.Parse(s)
		c, cerr = cidutil.Parse(s)
		k, kerr = cidutil.ParseKey(s)
		note(checkCID("parse "+s, g, gerr, c, cerr, k, kerr))

		if a, err := acbor.ParseCIDString(s); err == nil {
			g, gerr := cid.Decode(s)
			if gerr != nil || !bytes.Equal(a.Bytes(), g.Bytes()) || a.String() != s {
				note("atmos accepts what go-cid does not, or differently: " + quote(s))
			}
		}
	}
	for _, b := range raws {
		g, gerr := cid.Cast(b)
		c, cerr := cidutil.Cast(b)
		k, kerr := cidutil.CastKey(b)
		note(checkCID("bytes "+string(b), g, gerr, c, cerr, k, kerr))
		if a, err := acbor.ParseCIDBytes(b); err == nil {
			g, gerr := cid.Cast(b)
			if gerr != nil || !bytes.Equal(a.Bytes(), g.Bytes()) {
				note("atmos accepts bytes go-cid does not")
			}
		}
	}
	if accepted == 0 || accepted == len(strs) || unsupported == 0 || unsupported == accepted {
		t.Fatalf("degenerate corpus: %d strings, %d accepted, %d unsupported", len(strs), accepted, unsupported)
	}
	if len(diffs) > 0 {
		if len(diffs) > 25 {
			diffs = diffs[:25]
		}
		t.Fatalf("%d disagreements; first:\n%s", len(diffs), strings.Join(diffs, "\n"))
	}
	t.Logf("%d strings (%d accepted by go-cid, %d of those unsupported by atmos), %d byte forms", len(strs), accepted, unsupported, len(raws))
}

// TestIPFSCompatRoundTrip checks the go-cid boundary conversions.
func TestIPFSCompatRoundTrip(t *testing.T) {
	strs, _ := cidCorpus(t, 0)
	n := 0
	for _, s := range strs {
		g, err := cid.Decode(s)
		if err != nil {
			continue
		}
		k, err := cidutil.DecodeKey(s)
		if err != nil {
			t.Fatal(err)
		}
		if !ipfscompat.KeyToIPFS(k).Equals(g) {
			t.Fatalf("KeyToIPFS(%s) != go-cid", s)
		}
		a, err := ipfscompat.FromIPFS(g)
		if !atmosRepresentable(g) {
			if err == nil {
				t.Fatalf("FromIPFS accepted %s", g)
			}
			continue
		}
		n++
		if err != nil || !ipfscompat.ToIPFS(a).Equals(g) || a.String() != g.String() {
			t.Fatalf("round trip of %s: %v", g, err)
		}
		if kc, ok := k.CID(); !ok || kc != a || cidutil.KeyOf(a) != k {
			t.Fatalf("key of %s does not match", g)
		}
	}
	if n < 20 {
		t.Fatalf("only %d representable CIDs", n)
	}
	if c, err := ipfscompat.FromIPFS(cid.Undef); err != nil || c.Defined() || ipfscompat.ToIPFS(c).Defined() {
		t.Fatal("undefined CIDs do not map to each other")
	}
}

// TestFromSHA256Parity checks the streamed-upload CID against go-cid's.
func TestFromSHA256Parity(t *testing.T) {
	r := rand.New(rand.NewSource(9))
	for range 200 {
		data := make([]byte, r.Intn(4096))
		r.Read(data)
		sum := sha256.Sum256(data)
		for _, codec := range []uint64{cid.Raw, cid.DagCBOR} {
			got, err := cidutil.FromSHA256(codec, sum[:])
			if err != nil {
				t.Fatal(err)
			}
			want, _ := cid.V1Builder{Codec: codec, MhType: mh.SHA2_256}.Sum(data)
			if got.String() != want.String() || !bytes.Equal(got.Bytes(), want.Bytes()) || got != acbor.ComputeCID(codec, data) {
				t.Fatalf("FromSHA256 = %s, want %s", got, want)
			}
		}
	}
	if _, err := cidutil.FromSHA256(cid.DagProtobuf, make([]byte, 32)); err == nil {
		t.Fatal("accepted dag-pb")
	}
	if _, err := cidutil.FromSHA256(cid.Raw, make([]byte, 31)); err == nil {
		t.Fatal("accepted a short digest")
	}
}
