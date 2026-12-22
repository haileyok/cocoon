package lexicon

import (
	"fmt"
	"io/fs"
	"math/rand/v2"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/lexicons"
)

// After PlainQuery, net/url has to read what ParseParams reads, for every
// query that ParseParams accepts.
func TestPlainQueryReadsTheSame(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	accepted, rewritten := 0, 0
	var methods []*Method
	fs.WalkDir(lexicons.FS, ".", func(path string, d fs.DirEntry, err error) error {
		if name, ok := strings.CutSuffix(path, ".json"); ok {
			if m := MethodFor(strings.ReplaceAll(name, "/", ".")); m != nil && len(m.params) > 0 {
				methods = append(methods, m)
			}
		}
		return err
	})
	for _, m := range methods {
		for range 2000 {
			q := oddQuery(rng, m)
			p, err := m.ParseParams(q)
			if err != nil {
				continue
			}
			accepted++
			plain := PlainQuery(q)
			if plain != q {
				rewritten++
			}
			if again := PlainQuery(plain); again != plain {
				t.Fatalf("PlainQuery(%q) = %q, and of that %q", q, plain, again)
			}
			values, err := url.ParseQuery(plain)
			if err != nil {
				t.Fatalf("PlainQuery(%q) = %q: %v", q, plain, err)
			}
			for i := range m.params {
				name, v := m.params[i].name, &p.values[i]
				if m.params[i].schema.def != nil && !values.Has(name) {
					continue // a default, which no reader of the query can see
				}
				var want []string
				if v.count > 0 {
					want = append([]string{v.s}, v.rest...)
				}
				if got := values[name]; !slices.Equal(got, want) {
					t.Fatalf("%s?%s\nplain  %s\n%s is %q to ParseParams and %q to net/url", m.NSID, q, plain, name, want, got)
				}
			}
		}
	}
	if accepted < 10000 || rewritten < 5000 {
		t.Fatalf("only %d queries were accepted and %d rewritten", accepted, rewritten)
	}
}

// oddQuery makes a query of mostly good values, given in ways that readers
// could take differently.
func oddQuery(rng *rand.Rand, m *Method) string {
	good := []string{
		"did:plc:ewvi7nxzyoun6zhxrhs64oiz", "alice.test", "com.example.note", "self", "5", "true",
		"at://did:plc:ewvi7nxzyoun6zhxrhs64oiz/com.example.note/self", "3jzfcijpj2z2a",
		"bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku", "https://example.com/",
	}
	var pairs []string
	for i := range m.params {
		name := m.params[i].name
		v := good[rng.IntN(len(good))]
		for _, g := range rng.Perm(len(good)) {
			if accepts(&m.params[i], good[g]) {
				v = good[g]
				break
			}
		}
		escaped := fmt.Sprintf("%%%02x%s", name[0], name[1:])
		n := []string{name, escaped, strings.ToUpper(name)}[rng.IntN(20)/9]
		pairs = append(pairs, n+"="+v)
		for range rng.IntN(3) {
			pairs = append(pairs, []string{
				name + "=", name, "=" + v, "", name + "[]=" + v, strings.ToUpper(name) + "=" + v, escaped + "=",
				name + "=%zz", name + "=a;b", name + "=%ff", name + "=%", name + "=+", name + "=\xff", name + "=%00", name + "=" + v,
			}[rng.IntN(15)])
		}
	}
	rng.Shuffle(len(pairs), func(i, j int) { pairs[i], pairs[j] = pairs[j], pairs[i] })
	return strings.Join(pairs, "&")
}

func accepts(p *property, value string) bool {
	var v paramValue
	return v.add(p.schema, value) == nil && v.check(p) == nil
}

func BenchmarkPlainQuery(b *testing.B) {
	for name, q := range map[string]string{
		"plain": "repo=did%3Aplc%3Aewvi7nxzyoun6zhxrhs64oiz&collection=app.bsky.feed.post&limit=50",
		"odd":   "repo=&repo=did%3Aplc%3Aewvi7nxzyoun6zhxrhs64oiz&collection=app.bsky.feed.post&limit=50",
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				PlainQuery(q)
			}
		})
	}
}
