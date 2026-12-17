package lexicon

import (
	"io/fs"
	"reflect"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/lexicons"
)

// referenceRecords are the record types the reference PDS validates, with their
// kinds of record key: knownSchemas in pds/src/repo/prepare.ts, printed.
var referenceRecords = map[string]string{
	"app.bsky.actor.contentVisibilityDeclaration": "literal:self",
	"app.bsky.actor.link":                         "tid",
	"app.bsky.actor.profile":                      "literal:self",
	"app.bsky.actor.status":                       "literal:self",
	"app.bsky.feed.generator":                     "any",
	"app.bsky.feed.like":                          "tid",
	"app.bsky.feed.post":                          "tid",
	"app.bsky.feed.postgate":                      "tid",
	"app.bsky.feed.repost":                        "tid",
	"app.bsky.feed.threadgate":                    "tid",
	"app.bsky.graph.block":                        "tid",
	"app.bsky.graph.follow":                       "tid",
	"app.bsky.graph.list":                         "tid",
	"app.bsky.graph.listblock":                    "tid",
	"app.bsky.graph.listitem":                     "tid",
	"app.bsky.graph.referencelistoptout":          "tid",
	"app.bsky.graph.starterpack":                  "tid",
	"app.bsky.graph.verification":                 "tid",
	"app.bsky.labeler.service":                    "literal:self",
	"app.bsky.notification.declaration":           "literal:self",
	"chat.bsky.actor.declaration":                 "literal:self",
	"com.atproto.label.record":                    "tid",
	"com.atproto.lexicon.schema":                  "nsid",
	"com.atproto.memberspace.member":              "any",
	"com.atproto.space.policy":                    "literal:self",
	"com.germnetwork.declaration":                 "literal:self",
	"place.stream.chat.pinnedRecord":              "tid",
	"place.stream.chat.profile":                   "literal:self",
	"place.stream.livestream":                     "tid",
	"site.standard.document":                      "tid",
	"site.standard.graph.recommend":               "tid",
	"site.standard.graph.subscription":            "tid",
	"site.standard.publication":                   "tid",
	"site.standard.theme.basic":                   "tid",
	"social.grain.favorite":                       "tid",
	"social.grain.gallery":                        "tid",
	"social.grain.gallery.item":                   "tid",
	"social.grain.photo":                          "tid",
}

// TestEveryLexiconCompiles compiles every document, so that a bad reference or
// an unknown type in an update fails here and not in a request. It also checks
// that the record types are the reference's: one that is missing here would be
// stored unchecked.
func TestEveryLexiconCompiles(t *testing.T) {
	n := 0
	records := map[string]string{}
	fs.WalkDir(lexicons.FS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			t.Fatal(err)
		}
		nsid, ok := strings.CutSuffix(path, ".json")
		if d.IsDir() || !ok {
			return nil
		}
		nsid = strings.ReplaceAll(nsid, "/", ".")
		n++
		MethodFor(nsid)
		if r := RecordFor(nsid); r != nil {
			records[nsid] = r.key
		}
		return nil
	})
	if n < 200 {
		t.Fatalf("only %d documents", n)
	}
	if !reflect.DeepEqual(records, referenceRecords) {
		t.Errorf("record types: got %v\nwant %v", records, referenceRecords)
	}
	for _, nsid := range []string{"com.atproto.repo.strongRef", "com.example.none", "", "../go", "com/atproto"} {
		if m := MethodFor(nsid); m != nil {
			t.Errorf("%q is a method", nsid)
		}
	}
}

// TestRecord's messages are the reference's, from l.record(...).safeValidate
// with the path the PDS passes (testdata is not needed for so few).
func TestRecord(t *testing.T) {
	for _, nsid := range []string{"com.example.thing", "com.atproto.sync.getBlob", "com.atproto.repo.strongRef"} {
		if RecordFor(nsid) != nil {
			t.Errorf("%s is a record", nsid)
		}
	}
	const at = `"createdAt":"2026-01-01T00:00:00Z"`
	const post = `{"$type":"app.bsky.feed.post",` + at
	const color = `{"$type":"site.standard.theme.color#rgb","r":1,"g":2,"b":3}`
	const cid = "bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a"
	for _, tc := range []struct{ nsid, record, want string }{
		{"app.bsky.feed.post", post + `,"text":"x"}`, ""},
		{"app.bsky.feed.post", post + `}`, `Missing required key "text" at $.record`},
		{"app.bsky.feed.post", `{` + at + `,"text":"x"}`, `Expected "app.bsky.feed.post" (got undefined) at $.record.$type`},
		{"app.bsky.feed.post", `{"$type":"app.bsky.feed.like",` + at + `,"text":"x"}`, `Expected "app.bsky.feed.post" (got "app.bsky.feed.like") at $.record.$type`},
		{"app.bsky.feed.post", `{"$type":"app.bsky.feed.like",` + at + `}`, `Missing required key "text" at $.record`},
		{"app.bsky.feed.post", post + `,"text":{"$link":"` + cid + `"}}`, `Expected string value type (got cid) at $.record.text`},
		{"app.bsky.feed.post", post + `,"text":"` + strings.Repeat("e\u0301", 301) + `"}`, `grapheme too big (maximum 300, got 301) at $.record.text`},
		{"app.bsky.feed.post", post + `,"text":"x","embed":{"$type":"app.bsky.embed.images","images":[{"alt":"","image":"nope"}]}}`, `Expected blob value type (got "nope") at $.record.embed.images[0].image`},
		// One record type inside another.
		{"site.standard.publication", `{"$type":"site.standard.publication","url":"https://a.test","name":"n","basicTheme":{}}`, `Missing required key "accent" at $.record.basicTheme`},
		{"site.standard.publication", `{"$type":"site.standard.publication","url":"https://a.test","name":"n","basicTheme":{"background":` + color + `,"foreground":` + color + `,"accent":` + color + `,"accentForeground":` + color + `}}`, `Expected "site.standard.theme.basic" (got undefined) at $.record.basicTheme.$type`},
	} {
		got := ""
		if err := RecordFor(tc.nsid).Check([]byte(tc.record), ".record"); err != nil {
			got = err.Error()
		}
		if got != tc.want {
			t.Errorf("%.90s\n got %s\nwant %s", tc.record, got, tc.want)
		}
	}
	for _, tc := range []struct{ nsid, key, want string }{
		{"app.bsky.feed.post", "3jzfcijpj2z2a", ""},
		{"app.bsky.feed.post", "self", `Invalid TID string format at $`},
		{"app.bsky.actor.profile", "self", ""},
		{"app.bsky.actor.profile", "other", `Expected "self" (got "other") at $`},
		{"app.bsky.feed.generator", "a/b", `Invalid record-key string format at $`},
	} {
		got := ""
		if err := RecordFor(tc.nsid).CheckKey(tc.key); err != nil {
			got = err.Error()
		}
		if got != tc.want {
			t.Errorf("%s key %q: got %s, want %s", tc.nsid, tc.key, got, tc.want)
		}
	}
}
