package client

import (
	"bytes"
	"encoding/base64"
	"errors"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"
)

// hostileSize is the most that can arrive at once: a fetched document.
const hostileSize = maxDocumentBytes

// wantCheap fails if f needs more time than its input justifies. These take
// milliseconds; when they were quadratic they took 8 to 33 seconds.
func wantCheap(t *testing.T, f func()) {
	t.Helper()
	start := time.Now()
	f()
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("took %s", took.Round(time.Millisecond))
	}
}

// distinctWords is about size bytes of words that are all different.
func distinctWords(size int, separator string) string {
	var b strings.Builder
	for i := uint32(0); b.Len() < size; i++ {
		b.WriteString(separator)
		for v := i; ; v /= 26 {
			b.WriteByte(byte('a' + v%26))
			if v < 26 {
				break
			}
		}
	}
	return b.String()
}

// Anyone can send a client_id, with no sign-in, to pages that look it up.
func TestLongScopesAreCheap(t *testing.T) {
	m, _ := testManager(map[string]document{"/client-metadata.json": {contentType: "application/json",
		body: strings.Replace(publicClient, `"scope":"atproto`, `"scope":"atproto`+distinctWords(hostileSize-1024, " "), 1)}})
	for name, id := range map[string]string{
		"loopback client_id": "http://localhost?scope=atproto" + distinctWords(hostileSize, "+"),
		"metadata":           testClientID,
	} {
		t.Run(name, func(t *testing.T) {
			wantCheap(t, func() {
				if _, err := m.GetClient(t.Context(), id); err != nil {
					t.Errorf("%.200s", err)
				}
			})
		})
	}
}

// The value reported has to be the reference's: the first one that comes again
// later, not the first repetition.
func TestFirstDuplicate(t *testing.T) {
	for values, want := range map[string]string{
		"": "", "a": "", "a b c": "", "a a": "a", "a b b a": "a", "b a a b": "b", "c a b b a": "a", "a b c c": "c",
	} {
		if got := firstDuplicate(strings.Fields(values)); got != want {
			t.Errorf("%q: %q, want %q", values, got, want)
		}
	}
	r := rand.New(rand.NewPCG(1, 2))
	for range 2000 {
		values := make([]string, r.IntN(8))
		for i := range values {
			values[i] = string(rune('a' + r.IntN(6)))
		}
		// What the reference does: values.find((v, i, a) => a.includes(v, i + 1)).
		want := ""
		for i, v := range values {
			if slices.Contains(values[i+1:], v) {
				want = v
				break
			}
		}
		if got := firstDuplicate(values); got != want {
			t.Errorf("%q: %q, want %q", values, got, want)
		}
	}
}

// The requested URI comes in a request body, and is as long as that allows.
func TestLongRedirectURIsAreCheap(t *testing.T) {
	var registered []string
	for word := range strings.FieldsSeq(distinctWords(hostileSize/4, " ")) {
		registered = append(registered, "http://[::1]/"+word)
	}
	c := &Client{Metadata: &Metadata{RedirectURIs: registered}}
	wantCheap(t, func() {
		if c.IsRedirectURIAllowed("http://[::1]/" + strings.Repeat("-", hostileSize/2)) {
			t.Error("allowed")
		}
	})
	if last := registered[len(registered)-1]; !c.IsRedirectURIAllowed(strings.Replace(last, "[::1]", "[::1]:49152", 1)) {
		t.Errorf("%s refused on another port", last)
	}
}

func TestLongInternationalHostsAreCheap(t *testing.T) {
	han := make([]rune, hostileSize/3)
	for i := range han {
		han[i] = rune(0x4e00 + i%20000)
	}
	// As one name, and as many: each of these is shorter than Node's limit.
	one := "https://" + string(han) + ".dev/cb"
	var many []string
	for part := range slices.Chunk(han, 5000) {
		many = append(many, "https://"+string(part)+".dev/cb")
	}
	wantCheap(t, func() {
		for _, uri := range append(many, one) {
			if len(checkRedirectURI(uri)) == 0 {
				t.Errorf("%.40s accepted", uri)
			}
		}
	})
}

// The longest name DNS allows has 253 characters in its ASCII form.
func TestLongHosts(t *testing.T) {
	label := strings.Repeat("a", 61) + "."
	for name, tt := range map[string]struct {
		host string
		want bool
	}{
		"longest name in DNS, converted":   {"xn--bcher-kva." + strings.Repeat(label, 3) + strings.Repeat("b", 49) + ".dev", true},
		"one too long":                     {"xn--bcher-kva." + strings.Repeat(label, 3) + strings.Repeat("b", 50) + ".dev", false},
		"one too long, but plain":          {strings.Repeat(label, 4) + "bb.dev", true},
		"253 characters, more when ASCII":  {strings.Repeat("\u00fc", 249) + ".dev", true},
		"254 characters, more when ASCII":  {strings.Repeat("\u00fc", 250) + ".dev", false},
		"escaped":                          {strings.Repeat("%C3%BC", 250) + ".dev", false},
		"characters that take three bytes": {strings.Repeat("\u4e00", 249) + ".dev", true},
	} {
		if _, err := parseWebURL("https://" + tt.host + "/"); (err == nil) != tt.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A client can publish a key as large as its document allows. This one is a quarter
// of that, and took more than six seconds for each assertion.
func TestHugeRSAKeysAreCheap(t *testing.T) {
	huge := bytes.Repeat([]byte{0xff}, 800_000/8)
	key := Key{"kty": "RSA", "e": "AQAB", "n": base64.RawURLEncoding.EncodeToString(huge)}
	signature := base64.RawURLEncoding.EncodeToString(append([]byte{0x7f}, huge[1:]...))
	wantCheap(t, func() {
		for _, alg := range []string{"RS256", "PS256"} {
			if _, err := key.Verify(alg, "signed", signature); !errors.Is(err, ErrBadSignature) {
				t.Errorf("%s: %v", alg, err)
			}
		}
	})
}
