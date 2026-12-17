package server

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/jsonscan"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/lexicon"
	"github.com/ipfs/go-cid"
	"github.com/jcalabro/atmos"
)

// recordVector is a write of testdata/record_vectors.json.gz and what the
// reference PDS answered.
type recordVector struct {
	Type     string
	Record   string
	Rkey     string
	Validate *bool
	Status   string // "" if not validated
	Cid      string
	Error    string // "" if accepted
}

func readRecordVectors(t testing.TB) []recordVector {
	t.Helper()
	f, err := os.Open("testdata/record_vectors.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var vectors []recordVector
	if err := json.NewDecoder(z).Decode(&vectors); err != nil {
		t.Fatal(err)
	}
	return vectors
}

// prepareVector does what a handler does with a record.
func prepareVector(rm *RepoMan, v recordVector) (*preparedRecord, error) {
	raw, err := jsonscan.Parse([]byte(v.Record))
	if err != nil {
		return nil, err
	}
	record, err := parseRecordInput(raw, "record")
	if err != nil {
		return nil, err
	}
	return rm.prepareRecord(recordInput{collection: v.Type, rkey: &v.Rkey, raw: raw, record: record, validate: v.Validate, path: ".record"})
}

// Every record type the reference knows, with each place in its records broken
// in each way the schema forbids: the same ones are refused here, with the
// same message, and the rest get the same CID.
func TestRecordsMatchReference(t *testing.T) {
	rm := &RepoMan{clock: atmos.NewTIDClock(0)}
	vectors := readRecordVectors(t)
	types := map[string]bool{}
	accepted, refused, wrong := 0, 0, 0
	for _, v := range vectors {
		got, err := prepareVector(rm, v)
		what := ""
		switch {
		case err != nil:
			refused++
			var invalid invalidWriteError
			var input lexdata.InputError
			if !errors.As(err, &invalid) && !errors.As(err, &input) {
				what = fmt.Sprintf("not the client's error: %v", err)
			} else if err.Error() != v.Error {
				what = err.Error()
			}
		case v.Error != "":
			what = "accepted"
		default:
			accepted++
			if lexicon.RecordFor(v.Type) != nil {
				types[v.Type] = true
			}
			if status := derefString(got.status); status != v.Status || got.cid.String() != v.Cid {
				what = fmt.Sprintf("%q %s", status, got.cid)
			}
		}
		if what != "" {
			if wrong++; wrong <= 20 {
				t.Errorf("%s at %q, validate %v: %.300s\n got %s\nwant %s%s %s", v.Type, v.Rkey, v.Validate, v.Record, what, v.Error, v.Status, v.Cid)
			}
		}
	}
	t.Logf("%d records of %d types: %d accepted, %d refused, %d wrong", len(vectors), len(types), accepted, refused, wrong)
	if len(types) < 38 || accepted < 1000 || refused < 3000 {
		t.Error("the vectors do not cover enough")
	}
}

// validate has three states: unset checks the types known here and says
// "unknown" for the rest, true refuses those, and false checks nothing.
func TestValidateStates(t *testing.T) {
	const (
		good    = `"collection":"app.bsky.feed.post","rkey":"3k2yihcrlxs2c","record":{"text":"a","createdAt":"2026-01-01T00:00:00Z"}`
		bad     = `"collection":"app.bsky.feed.post","rkey":"3k2yihcrlxs2c","record":{"text":"a"}`
		badKey  = `"collection":"app.bsky.feed.post","rkey":"a","record":{"text":"a","createdAt":"2026-01-01T00:00:00Z"}`
		unknown = `"collection":"com.example.foo","rkey":"a","record":{"text":5}`
	)
	const missing = `Invalid app.bsky.feed.post record: Missing required key "createdAt" at $`
	const keyError = `Invalid record key for app.bsky.feed.post: Invalid TID string format at $`
	for _, tc := range []struct{ write, validate, status, err string }{
		{good, ``, "valid", ""},
		{good, `"validate":true,`, "valid", ""},
		{good, `"validate":false,`, "", ""},
		{bad, ``, "", missing},
		{bad, `"validate":true,`, "", missing},
		{bad, `"validate":false,`, "", ""},
		{badKey, ``, "", keyError},
		{badKey, `"validate":true,`, "", keyError},
		{badKey, `"validate":false,`, "", ""},
		{unknown, ``, "unknown", ""},
		{unknown, `"validate":true,`, "", "Unknown lexicon type: com.example.foo"},
		{unknown, `"validate":false,`, "", ""},
	} {
		s := newRecordWriteServer(t)
		for _, method := range []string{"createRecord", "putRecord", "applyWrites"} {
			body := `{"repo":"$DID",` + tc.validate + tc.write + `}`
			path := ".record"
			if method == "applyWrites" {
				// Second in the batch, for the error's path.
				body = `{"repo":"$DID",` + tc.validate + `"writes":[{"$type":"com.atproto.repo.applyWrites#delete","collection":"com.example.foo","rkey":"none"},` +
					`{"$type":"com.atproto.repo.applyWrites#create",` + strings.Replace(tc.write, `"record"`, `"value"`, 1) + `}]}`
				path = ".writes[1].record"
			}
			code, out := s.post(t, method, body)
			want := tc.err
			if want == missing {
				want += path
			}
			if tc.err != "" {
				if code != 400 || out["error"] != "InvalidRequest" || out["message"] != want {
					t.Errorf("%s %s: %d %v, want 400 %s", method, body, code, out, want)
				}
				continue
			}
			if results, ok := out["results"].([]any); ok {
				out = results[1].(map[string]any)
			}
			if status, _ := out["validationStatus"].(string); code != 200 || status != tc.status {
				t.Errorf("%s %s: %d %v, want status %q", method, body, code, out, tc.status)
			}
			for _, r := range s.records(t) {
				mustApply(t, s.Server, s.acct.Did, Op{Type: OpTypeDelete, Collection: r.Nsid, Rkey: &r.Rkey})
			}
		}
	}

	// A key the server chooses is checked too.
	s := newRecordWriteServer(t)
	code, out := s.post(t, "createRecord", `{"repo":"$DID","collection":"app.bsky.actor.profile","record":{}}`)
	if msg, _ := out["message"].(string); code != 400 || !strings.HasPrefix(msg, `Invalid record key for app.bsky.actor.profile: Expected "self" (got "3`) {
		t.Errorf("profile without a key: %d %v", code, out)
	}
}

// Records from before validation, or written without it, can break their
// lexicon. They can still be read, listed, exported, imported and deleted.
func TestInvalidRecordsStayUsable(t *testing.T) {
	s := newRecordWriteServer(t)
	invalid := MarshalableMap{"$type": "app.bsky.feed.post", "text": int64(5)}
	root, blocks, _ := importFixture(t, s.acct.Did, []string{"app.bsky.feed.post/not-a-tid"}, invalid)
	car := importCAR(t, []cid.Cid{root}, blocks)
	if code, msg := callImportRepo(t, s.Server, s.acct, bytes.NewReader(car)); code != 200 {
		t.Fatalf("import: %d %s", code, msg)
	}
	get := func(path string) string {
		t.Helper()
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, httptest.NewRequest("GET", "/xrpc/com.atproto."+strings.ReplaceAll(path, "$DID", s.acct.Did), nil))
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
		return w.Body.String()
	}
	for _, path := range []string{
		"repo.getRecord?repo=$DID&collection=app.bsky.feed.post&rkey=not-a-tid",
		"repo.listRecords?repo=$DID&collection=app.bsky.feed.post",
	} {
		if body := get(path); !strings.Contains(body, `"text":5`) {
			t.Errorf("%s: %s", path, body)
		}
	}
	exported := get("sync.getRepo?did=$DID")
	if code, msg := callImportRepo(t, s.Server, s.acct, strings.NewReader(exported)); code != 200 {
		t.Fatalf("import of the export: %d %s", code, msg)
	}
	// A put has to be valid, even of the same record.
	if code, out := s.post(t, "putRecord", `{"repo":"$DID","collection":"app.bsky.feed.post","rkey":"not-a-tid","record":{"text":5}}`); code != 400 {
		t.Errorf("put: %d %v, want 400", code, out)
	}
	if code, out := s.post(t, "deleteRecord", `{"repo":"$DID","collection":"app.bsky.feed.post","rkey":"not-a-tid"}`); code != 200 || len(s.records(t)) != 0 {
		t.Errorf("delete: %d %v", code, out)
	}
}

// What a record costs before the repository is locked, with and without
// validation.
func BenchmarkPrepareRecord(b *testing.B) {
	rm := &RepoMan{clock: atmos.NewTIDClock(0)}
	const ref = `{"uri":"at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/app.bsky.feed.post/3k2yihcrlxs2c","cid":"bafyreib2ekdbxphlgskkbpgagdgnlyf7f2bz4fnjslttpuo3tta5ijjsle"}`
	const post = `{"$type":"app.bsky.feed.post","text":"A post of an ordinary length, with a mention of @alice.example.com and a link to example.com/page.","createdAt":"2026-01-01T00:00:00.000Z","langs":["en"]`
	for _, bc := range []struct{ name, typ, record string }{
		{"like", "app.bsky.feed.like", `{"$type":"app.bsky.feed.like","createdAt":"2026-01-01T00:00:00.000Z","subject":` + ref + `}`},
		{"post", "app.bsky.feed.post", post + `}`},
		{"reply", "app.bsky.feed.post", post + `,"reply":{"root":` + ref + `,"parent":` + ref + `},"facets":[` +
			`{"index":{"byteStart":51,"byteEnd":69},"features":[{"$type":"app.bsky.richtext.facet#mention","did":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}]},` +
			`{"index":{"byteStart":84,"byteEnd":100},"features":[{"$type":"app.bsky.richtext.facet#link","uri":"https://example.com/page"}]}]}`},
		{"long", "app.bsky.feed.post", strings.Replace(post, `"text":"`, `"text":"`+strings.Repeat("\u00e9t\u00e9 \U0001F469\u200d\U0001F4BB ", 30), 1) + `}`},
	} {
		for _, validate := range []bool{true, false} {
			b.Run(fmt.Sprintf("%s/validate=%v", bc.name, validate), func(b *testing.B) {
				v := recordVector{Type: bc.typ, Record: bc.record, Rkey: "3k2yihcrlxs2c", Validate: &validate}
				b.ReportAllocs()
				for range b.N {
					if _, err := prepareVector(rm, v); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// The validator reads the JSON and the encoder the parsed record. Of a
// repeated key both have to take the last, or an invalid value gets stored.
func TestRepeatedKeysAreJudgedAsStored(t *testing.T) {
	const post = `"createdAt":"2026-01-01T00:00:00Z"`
	const foo, bsky = `"collection":"com.example.foo"`, `"collection":"app.bsky.feed.post"`
	body := func(members ...string) string {
		return `{"repo":"$DID","rkey":"3k2yihcrlxs2c",` + strings.Join(members, ",") + `}`
	}
	for _, tc := range []struct{ body, err string }{
		{body(bsky, `"record":{"text":5,"text":"kept",`+post+`}`), ""},
		{body(bsky, `"record":{"text":"a","text":5,`+post+`}`), `Expected string value type (got 5) at $.record.text`},
		{body(bsky, `"record":{"text":"a","te\u0078t":5,`+post+`}`), `Expected string value type (got 5) at $.record.text`},
		{body(bsky, `"record":{"Text":5,"text":"kept",`+post+`}`), ""},
		{body(bsky, `"record":{"Text":"a",`+post+`}`), `Missing required key "text" at $.record`},
		{body(bsky, `"record":{"$type":"com.example.foo","$type":"app.bsky.feed.post","text":"kept",`+post+`}`), ""},
		{body(bsky, `"record":{"$type":"app.bsky.feed.post","$type":"com.example.foo","text":"a",`+post+`}`), `Invalid $type: expected app.bsky.feed.post, got com.example.foo`},
		{body(bsky, `"record":{"text":5}`, `"record":{"text":"kept",`+post+`}`), ""},
		{body(bsky, `"record":{"text":"a",`+post+`}`, `"record":{"text":5,`+post+`}`), `Expected string value type (got 5) at $.record.text`},
		{body(foo, bsky, `"record":{"text":5,`+post+`}`), `Expected string value type (got 5) at $.record.text`},
		{body(bsky, `"Collection":"com.example.foo"`, `"record":{"text":5,`+post+`}`), `Expected string value type (got 5) at $.record.text`},
		{body(bsky, `"Validate":false`, `"record":{"text":5,`+post+`}`), `Expected string value type (got 5) at $.record.text`},
		{body(bsky, `"validate":false`, `"validate":true`, `"record":{"text":5,`+post+`}`), `Expected string value type (got 5) at $.record.text`},
		{body(bsky, `"repo":"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"`, `"record":{"text":"a",`+post+`}`), `Account not found`},
	} {
		s := newRecordWriteServer(t)
		code, out := s.post(t, "putRecord", tc.body)
		records := s.records(t)
		if tc.err != "" {
			if msg, _ := out["message"].(string); code < 400 || !strings.HasSuffix(msg, tc.err) || len(records) != 0 {
				t.Errorf("%s: %d %v and %d records, want an error ending in %s", tc.body, code, out, len(records), tc.err)
			}
			continue
		}
		if code != 200 || len(records) != 1 || !bytes.Contains(records[0].Value, []byte("dtextdkept")) {
			t.Errorf("%s: %d %v %v", tc.body, code, out, records)
		}
	}
}

func TestWithMember(t *testing.T) {
	for object, want := range map[string]string{
		"{}":            `{"b":2}`,
		"{ \n\t }":      `{"b":2}`,
		`{"a":1}`:       `{"a":1,"b":2}`,
		"{ \"a\" : 1 }": `{ "a" : 1,"b":2}`,
	} {
		in := []byte(object)
		if got := string(withMember(in, `"b":2`)); got != want || string(in) != object {
			t.Errorf("withMember(%q) = %q, want %q", object, got, want)
		}
	}

	// An empty profile is valid, however it is written.
	s := newRecordWriteServer(t)
	for _, record := range []string{"{}", "{ }", "{\n}"} {
		code, out := s.post(t, "putRecord", `{"repo":"$DID","collection":"app.bsky.actor.profile","rkey":"self","record":`+record+`}`)
		if code != 200 || out["validationStatus"] != "valid" {
			t.Errorf("profile %q: %d %v", record, code, out)
		}
	}
}
