package atmoscompat

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	_ "github.com/bluesky-social/indigo/api/bsky" // registers app.bsky.* with lexutil
	ibsky "github.com/bluesky-social/indigo/api/bsky"
	lexutil "github.com/bluesky-social/indigo/lex/util"
	"github.com/haileyok/cocoon/internal/feedgen"
)

// feedOutcome is what handleProxyBskyFeedGetFeed does with a getRecord value:
// "input" (400), "server" (500) or the generator DID it proxies to.
func indigoFeedOutcome(value []byte) string {
	var out struct {
		Value *lexutil.LexiconTypeDecoder `json:"value"`
	}
	body := append(append([]byte(`{"uri":"at://x","value":`), value...), '}')
	if err := json.Unmarshal(body, &out); err != nil {
		return "server"
	}
	if out.Value == nil {
		return "server"
	}
	gen, ok := out.Value.Val.(*ibsky.FeedGenerator)
	if !ok || gen == nil {
		return "input"
	}
	return "did:" + gen.Did
}

func cocoonFeedOutcome(value []byte) string {
	did, err := feedgen.DID(value)
	if errors.Is(err, feedgen.ErrNotFeedGenerator) {
		return "input"
	}
	if err != nil {
		return "server"
	}
	return "did:" + did
}

const genType = `"$type":"app.bsky.feed.generator"`

// TestFeedGeneratorDIDParity covers well-formed generators, other registered
// types, missing and odd $type values, and each generator field given every
// JSON kind.
func TestFeedGeneratorDIDParity(t *testing.T) {
	base := map[string]string{
		"did":                 `"did:web:feed.example.com"`,
		"displayName":         `"Feed"`,
		"createdAt":           `"2024-01-01T00:00:00.000Z"`,
		"description":         `"d"`,
		"acceptsInteractions": `true`,
		"contentMode":         `"app.bsky.feed.defs#contentModeVideo"`,
		"descriptionFacets":   `[]`,
		"avatar":              `{"$type":"blob","ref":{"$link":"bafkreie5737gdxlw5i64vzichcalba3z2v5n6icifvx5xytvske7mr3hpm"},"mimeType":"image/png","size":1}`,
		"labels":              `{"$type":"com.atproto.label.defs#selfLabels","values":[{"val":"x"}]}`,
	}
	obj := func(fields map[string]string, extra ...string) []byte {
		parts := append([]string{}, extra...)
		for k, v := range fields {
			parts = append(parts, fmt.Sprintf("%q:%s", k, v))
		}
		return []byte("{" + strings.Join(parts, ",") + "}")
	}
	kinds := []string{`null`, `true`, `1`, `1.5`, `-1`, `""`, `"x"`, `[]`, `[1]`, `{}`, `{"a":1}`}

	var cases [][]byte
	cases = append(cases, obj(base, genType), obj(map[string]string{"did": base["did"]}, genType), []byte(`{`+genType+`}`))
	for k := range base {
		for _, v := range kinds {
			f := map[string]string{}
			for kk, vv := range base {
				f[kk] = vv
			}
			f[k] = v
			cases = append(cases, obj(f, genType))
		}
		f := map[string]string{}
		for kk, vv := range base {
			if kk != k {
				f[kk] = vv
			}
		}
		cases = append(cases, obj(f, genType))
	}
	for _, v := range kinds {
		cases = append(cases, obj(base, `"$type":`+v), obj(map[string]string{"unknown": v}, genType))
		// A did key of any kind on a non-generator record must not matter.
		cases = append(cases,
			[]byte(`{"$type":"app.bsky.feed.post","text":"hi","createdAt":"2024-01-01T00:00:00Z","did":`+v+`}`),
			[]byte(`{"$type":"app.bsky.actor.profile","did":`+v+`}`),
			[]byte(`{"$type":"app.bsky.actor.profile","DID":`+v+`}`),
			[]byte(`{"$type":"com.example.unregistered","did":`+v+`}`),
			[]byte(`{"$type":"app.bsky.feed.post","text":`+v+`}`))
	}
	for _, raw := range []string{
		`null`, `1`, `"s"`, `[]`, `{}`, `{"did":"did:web:x"}`,
		`{"$type":"app.bsky.feed.post","text":"hi","createdAt":"2024-01-01T00:00:00Z"}`,
		`{"$type":"app.bsky.actor.profile"}`,
		`{"$type":"app.bsky.graph.list","name":"n","purpose":"app.bsky.graph.defs#curatelist","createdAt":"2024-01-01T00:00:00Z"}`,
		`{` + genType + `,"did":"did:web:a","did":"did:web:b"}`,
		`{` + genType + `,"did":"did:web:é"}`,
		`{` + genType + `,"did":"did:web:a"} `,
		`{"did":"did:web:a",` + genType + `}`,
		`{"$TYPE":"app.bsky.feed.generator","did":"did:web:a"}`,
	} {
		cases = append(cases, []byte(raw))
	}
	r := rand.New(rand.NewSource(1))
	good := obj(base, genType)
	for range trials(3000, testing.Short()) {
		b := append([]byte{}, good...)
		switch r.Intn(3) {
		case 0:
			b[r.Intn(len(b))] = byte(r.Intn(256))
		case 1:
			i := r.Intn(len(b))
			b = append(b[:i], b[i+1:]...)
		case 2:
			i := r.Intn(len(b))
			b = append(b[:i], append([]byte{"{}[]\",:0n\\"[r.Intn(10)]}, b[i:]...)...)
		}
		cases = append(cases, b)
	}

	var agree, generators int
	known := map[string]int{}
	for _, c := range cases {
		io, co := indigoFeedOutcome(c), cocoonFeedOutcome(c)
		if io == co {
			agree++
			if strings.HasPrefix(co, "did:") {
				generators++
			}
			continue
		}
		if k := feedKnownDifference(c, io, co); k != "" {
			known[k]++
			continue
		}
		t.Errorf("value %s: indigo %s, cocoon %s", c, io, co)
	}
	if generators < 10 {
		t.Fatalf("only %d generator cases decoded on both sides; corpus is not exercising the happy path", generators)
	}
	for _, k := range []string{"unregistered type", "malformed non-generator", "unused field rejected by indigo"} {
		if known[k] == 0 {
			t.Errorf("no case exercised known difference %q; the corpus no longer covers it", k)
		}
	}
	t.Logf("%d/%d cases agree (%d decoded generators), known differences %v", agree, len(cases), generators, known)
}

// feedKnownDifference names a deliberate behaviour change, or "".
func feedKnownDifference(value []byte, indigo, cocoon string) string {
	var te struct {
		Type string `json:"$type"`
	}
	if json.Unmarshal(value, &te) == nil && te.Type != "" && te.Type != feedgen.NSID &&
		indigo == "server" && cocoon == "input" {
		// indigo decoded every record into its registered Go type, so it
		// 500ed on a $type it had no type for, or on a registered record
		// whose fields did not fit; cocoon answers "not a feed generator"
		// for every non-generator $type.
		if _, err := lexutil.NewFromType(te.Type); err != nil {
			return "unregistered type"
		}
		return "malformed non-generator"
	}
	// cocoon reads only $type and did. If indigo agrees once every other
	// field is dropped, the difference is indigo rejecting a field cocoon
	// never uses.
	var m map[string]json.RawMessage
	if json.Unmarshal(value, &m) == nil && indigo == "server" && strings.HasPrefix(cocoon, "did:") {
		reduced := map[string]json.RawMessage{}
		for _, k := range []string{"$type", "did"} {
			if v, ok := m[k]; ok {
				reduced[k] = v
			}
		}
		b, _ := json.Marshal(reduced)
		if indigoFeedOutcome(b) == cocoon {
			return "unused field rejected by indigo"
		}
	}
	return ""
}
