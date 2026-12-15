package atmoscompat

import (
	"bufio"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/jcalabro/atmos"

	"github.com/haileyok/cocoon/internal/lexsyntax"
)

// parser pairs indigo's and atmos's parser for one syntax. Each returns the
// parsed value as a string; ok is false when the input is rejected.
type parser struct {
	name   string
	seeds  string // testdata file prefix
	indigo func(string) (string, bool)
	atmos  func(string) (string, bool)
}

func wrap[T interface{ String() string }](f func(string) (T, error)) func(string) (string, bool) {
	return func(s string) (string, bool) {
		v, err := f(s)
		if err != nil {
			return "", false
		}
		return v.String(), true
	}
}

// parsers covers every syntax parser cocoon calls.
var parsers = []parser{
	{"did", "did", wrap(syntax.ParseDID), wrap(atmos.ParseDID)},
	{"handle", "handle", wrap(syntax.ParseHandle), wrap(atmos.ParseHandle)},
	{"handle-normalized", "handle",
		func(s string) (string, bool) {
			h, err := syntax.ParseHandle(s)
			return h.Normalize().String(), err == nil
		},
		func(s string) (string, bool) {
			h, err := atmos.ParseHandle(s)
			return h.Normalize().String(), err == nil
		}},
	{"nsid", "nsid", wrap(syntax.ParseNSID), wrap(atmos.ParseNSID)},
	{"tid", "tid", wrap(syntax.ParseTID), wrap(atmos.ParseTID)},
	{"recordkey", "recordkey", wrap(syntax.ParseRecordKey), wrap(atmos.ParseRecordKey)},
	// atmos.ParseATURI also accepts at:space/ references, which indigo
	// rejects; that class is pinned in TestATURIKnownDifference and left out
	// here.
	{"aturi", "aturi", wrap(syntax.ParseATURI), atmosATURIOutsideSpaceRefs},
	// atmos's uri and language parsers accept different inputs (see
	// TestURILanguageKnownDifference), so cocoon keeps indigo's rules in
	// internal/lexsyntax; compare against that.
	{"uri", "uri", wrap(syntax.ParseURI), lexsyntaxParser(lexsyntax.ValidURI)},
	{"language", "language", wrap(syntax.ParseLanguage), lexsyntaxParser(lexsyntax.ValidLanguage)},
	{"atidentifier", "atidentifier", wrap(syntax.ParseAtIdentifier), wrap(atmos.ParseATIdentifier)},
	// The Lexicon "cid" string check getRecord applies to its cid param;
	// atmos has no syntax-only form, so cocoon mirrors indigo's.
	{"cid", "cid", wrap(syntax.ParseCID), lexsyntaxParser(lexsyntax.ValidCID)},
}

func lexsyntaxParser(valid func(string) error) func(string) (string, bool) {
	return func(s string) (string, bool) {
		if valid(s) != nil {
			return "", false
		}
		return s, true
	}
}

// Known difference: atmos's ParseURI and ParseLanguage disagree with indigo
// (upper-case schemes, non-ASCII in URIs, four-letter primary language tags,
// single-letter subtags). Pinned so a change in atmos is noticed.
func TestURILanguageKnownDifference(t *testing.T) {
	for _, tc := range []struct {
		name   string
		in     string
		indigo func(string) (string, bool)
		atmos  func(string) (string, bool)
	}{
		{"uri-upper-scheme", "HTTPS://example.com", wrap(syntax.ParseURI), wrap(atmos.ParseURI)},
		{"uri-non-ascii", "https://exémple.com", wrap(syntax.ParseURI), wrap(atmos.ParseURI)},
		{"lang-four-letters", "jaja", wrap(syntax.ParseLanguage), wrap(atmos.ParseLanguage)},
		{"lang-single-letter-subtag", "ja-K", wrap(syntax.ParseLanguage), wrap(atmos.ParseLanguage)},
	} {
		_, iok := tc.indigo(tc.in)
		_, aok := tc.atmos(tc.in)
		if iok == aok {
			t.Errorf("%s: indigo and atmos now agree on %q (ok=%v); reconsider internal/lexsyntax", tc.name, tc.in, iok)
		}
	}
}

// readSeeds loads every non-comment line of the interop files for prefix from
// both libraries' copies.
func readSeeds(t *testing.T, prefix string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("testdata", "syntax", "*", prefix+"_*.txt"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no seed files for %s (%v)", prefix, err)
	}
	seen := map[string]bool{}
	var out []string
	for _, f := range files {
		fh, err := os.Open(f)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(fh)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "#") || seen[line] {
				continue
			}
			seen[line] = true
			out = append(out, line)
		}
		_ = fh.Close()
		if err := sc.Err(); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

// alphabet biases mutations toward characters that matter to atproto syntax.
var alphabet = []rune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" +
	".:-_~%/#?@!$&'()*+,;=[] \t\n\x00\x7f" + "é🙂​￿")

func mutate(r *rand.Rand, s string) string {
	b := []rune(s)
	for range 1 + r.Intn(3) {
		ch := alphabet[r.Intn(len(alphabet))]
		switch op := r.Intn(7); {
		case op == 0 && len(b) > 0: // delete
			i := r.Intn(len(b))
			b = append(b[:i], b[i+1:]...)
		case op == 1: // insert
			i := r.Intn(len(b) + 1)
			b = append(b[:i], append([]rune{ch}, b[i:]...)...)
		case op == 2 && len(b) > 0: // replace
			b[r.Intn(len(b))] = ch
		case op == 3: // case flip
			b = []rune(strings.ToUpper(string(b)))
		case op == 4 && len(b) > 0: // truncate
			b = b[:r.Intn(len(b))]
		case op == 5 && len(b) > 0: // duplicate a tail, pushing on length limits
			b = append(b, b[r.Intn(len(b)):]...)
		default: // pad toward length limits
			b = append(b, []rune(strings.Repeat(string(ch), r.Intn(300)))...)
		}
	}
	return string(b)
}

// TestSyntaxParserParity requires indigo and atmos to accept exactly the same
// inputs and return the same parsed string, over the interop seeds and
// seeded random mutations of them.
func TestSyntaxParserParity(t *testing.T) {
	perSeed := trials(200, testing.Short())
	for _, p := range parsers {
		t.Run(p.name, func(t *testing.T) {
			seeds := readSeeds(t, p.seeds)
			r := rand.New(rand.NewSource(int64(len(p.name))))
			inputs := append([]string{}, seeds...)
			for _, s := range seeds {
				for range perSeed {
					inputs = append(inputs, mutate(r, s))
				}
			}
			var diffs []string
			accepted := 0
			for _, in := range inputs {
				iv, iok := p.indigo(in)
				av, aok := p.atmos(in)
				if iok {
					accepted++
				}
				if iok != aok || iv != av {
					diffs = append(diffs, formatDiff(in, iv, iok, av, aok))
				}
			}
			// Guard against a vacuous pass: the corpus must exercise both sides.
			if accepted == 0 || accepted == len(inputs) {
				t.Fatalf("degenerate corpus: %d of %d accepted", accepted, len(inputs))
			}
			if len(diffs) > 0 {
				n := len(diffs)
				sort.Strings(diffs)
				if len(diffs) > 25 {
					diffs = diffs[:25]
				}
				t.Errorf("%d disagreements over %d inputs (%d accepted by indigo); first:\n%s",
					n, len(inputs), accepted, strings.Join(diffs, "\n"))
			}
			t.Logf("%d inputs, %d accepted by indigo", len(inputs), accepted)
		})
	}
}

func formatDiff(in, iv string, iok bool, av string, aok bool) string {
	return "  input " + quote(in) + ": indigo " + verdict(iv, iok) + " | atmos " + verdict(av, aok)
}

func verdict(v string, ok bool) string {
	if !ok {
		return "reject"
	}
	return "accept " + quote(v)
}

func quote(s string) string {
	if len(s) > 80 {
		s = s[:80] + "…"
	}
	return "\"" + strings.ToValidUTF8(s, "�") + "\""
}

// TestTIDParity checks TID construction and decoding, which cocoon uses for
// record keys and revisions.
func TestTIDParity(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	for range trials(20000, testing.Short()) {
		v := r.Uint64() // includes the high bit, which both must clear
		if it, at := syntax.NewTIDFromInteger(v), atmos.NewTIDFromInteger(v); it.String() != string(at) {
			t.Fatalf("NewTIDFromInteger(%d): indigo=%s atmos=%s", v, it, at)
		}
		micros := r.Int63n(1 << 53)
		clock := uint(r.Intn(1024))
		it, at := syntax.NewTID(micros, clock), atmos.NewTID(micros, clock)
		if it.String() != string(at) {
			t.Fatalf("NewTID(%d,%d): indigo=%s atmos=%s", micros, clock, it, at)
		}
		if !it.Time().Equal(at.Time()) || it.Integer() != at.Integer() || it.ClockID() != at.ClockID() {
			t.Fatalf("TID %s decodes differently: time %v/%v int %d/%d clock %d/%d",
				it, it.Time(), at.Time(), it.Integer(), at.Integer(), it.ClockID(), at.ClockID())
		}
		ts := time.UnixMicro(micros)
		if a, b := syntax.NewTIDFromTime(ts, clock), atmos.NewTIDFromTime(ts, clock); a.String() != string(b) {
			t.Fatalf("NewTIDFromTime(%v,%d): indigo=%s atmos=%s", ts, clock, a, b)
		}
	}
}

// TestTIDClockParity checks that clocks seeded from the same TID advance the
// same way: strictly increasing, never repeating, keeping the clock id.
func TestTIDClockParity(t *testing.T) {
	seed := syntax.NewTIDFromTime(time.Now().Add(time.Hour), 5)
	ic := syntax.ClockFromTID(seed)
	ac := atmos.ClockFromTID(atmos.TID(seed.String()))
	prevI, prevA := seed.String(), seed.String()
	for range trials(10000, testing.Short()) {
		ni, na := ic.Next().String(), string(ac.Next())
		if ni <= prevI || na <= prevA {
			t.Fatalf("clock did not advance: indigo %s->%s atmos %s->%s", prevI, ni, prevA, na)
		}
		if atmos.TID(ni).ClockID() != 5 || atmos.TID(na).ClockID() != 5 {
			t.Fatalf("clock id changed: indigo %s atmos %s", ni, na)
		}
		prevI, prevA = ni, na
	}
}

// atmosATURIOutsideSpaceRefs is atmos.ParseATURI, except that at:space/
// inputs report indigo's answer (rejected): the known difference
// TestATURIKnownDifference pins.
func atmosATURIOutsideSpaceRefs(s string) (string, bool) {
	if strings.HasPrefix(s, "at:space/") {
		return "", false
	}
	return wrap(atmos.ParseATURI)(s)
}

// TestATURIKnownDifference pins that atmos.ParseATURI, which cocoon uses
// (getFeed included), accepts space references indigo rejects. Hailey chose
// plain atmos parsing (2026-12-15): a space reference has no repo, so getFeed
// forwards getRecord with an empty repo and the AppView's 400 comes back.
func TestATURIKnownDifference(t *testing.T) {
	var n int
	for _, s := range append(readSeeds(t, "aturi"),
		"at:space/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/com.example.space/self",
		"at:space/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/com.example.space/self/did:plc:bbbbbbbbbbbbbbbbbbbbbbbb/app.bsky.feed.generator/foo",
	) {
		if !strings.HasPrefix(s, "at:space/") {
			continue
		}
		n++
		_, ierr := syntax.ParseATURI(s)
		if ierr == nil {
			t.Fatalf("indigo now accepts %q; drop this known difference", s)
		}
		u, err := atmos.ParseATURI(s)
		if err != nil {
			continue // atmos rejects malformed space refs too
		}
		if u.Authority().String() != "" {
			t.Fatalf("%q: atmos gives authority %q; getFeed would query a real repo", s, u.Authority())
		}
	}
	if n < 2 {
		t.Fatal("no space references in the seeds")
	}
}
