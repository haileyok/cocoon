package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// Space records are read and validated as public ones are, through
// prepareRecord. The answers are the reference's at 941254a.
func TestSpaceRecordsAreValidated(t *testing.T) {
	n := newSpaceNet(t)
	alice := n.newPDS().createActor("alice")
	sp := createSpace(t, alice, spaceOpts{})
	_, blobCid := spaceBlobsUpload(t, alice, []byte("legacy"))
	const post, note = "app.bsky.feed.post", "com.example.note"
	const created = `"createdAt":"2026-12-17T00:00:00.000Z"`
	valid := `{"text":"hi",` + created + `}`
	slur, err := base64.StdEncoding.DecodeString("bi1pLmdfZ2Vycw==")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, collection, rkey, record, validate string
		status, message                          string // a message means 400 InvalidRequest
		// in applyWrites, if it is another, as the path is
		batchMessage string
	}{
		{name: "a valid post", collection: post, record: valid, status: "valid"},
		{name: "a valid post, validated", collection: post, record: valid, validate: "true", status: "valid"},
		{name: "a post of a wrong shape", collection: post, record: `{"text":5,` + created + `}`,
			message:      "Invalid app.bsky.feed.post record: Expected string value type (got 5) at $.record.text",
			batchMessage: "Invalid app.bsky.feed.post record: Expected string value type (got 5) at $.writes[0].value.text"},
		{name: "a post of a wrong shape, unvalidated", collection: post, record: `{"text":5}`, validate: "false"},
		{name: "a post with another key", collection: post, rkey: "abc", record: valid, message: "Invalid record key for app.bsky.feed.post: Invalid TID string format at $"},
		{name: "a profile not at self", collection: "app.bsky.actor.profile", rkey: "x", record: `{}`, message: `Invalid record key for app.bsky.actor.profile: Expected "self" (got "x") at $`},
		{name: "an unknown type", collection: note, record: `{}`, status: "unknown"},
		{name: "an unknown type, validated", collection: note, record: `{}`, validate: "true", message: "Unknown lexicon type: com.example.note"},
		{name: "an integer JSON can't hold", collection: note, record: `{"t":9007199254740993}`, message: "Invalid number (got 9007199254740992)"},
		{name: "the same, negative", collection: note, record: `{"t":-9007199254740993}`, message: "Invalid number (got -9007199254740992)"},
		{name: "the largest integer", collection: note, record: `{"t":9007199254740991}`, status: "unknown"},
		{name: "a fraction", collection: note, record: `{"t":1.5}`, message: "Invalid number (got 1.5)"},
		{name: "a $type that is no string", collection: note, record: `{"$type":5}`, message: "Invalid $type property (number)"},
		{name: "an empty $type", collection: note, record: `{"$type":""}`, message: "Empty $type property"},
		{name: "another $type", collection: note, record: `{"$type":"com.example.other"}`, message: "Invalid $type: expected com.example.note, got com.example.other"},
		{name: "a bad link", collection: note, record: `{"l":{"$link":"x"}}`, message: "Invalid $link object"},
		{name: "bad bytes", collection: note, record: `{"b":{"$bytes":"!"}}`, message: "Invalid $bytes object"},
		{name: "a slur in the key", collection: note, rkey: string(slur), record: `{}`, message: "Unacceptable slur in record key"},
		{name: "a legacy blob", collection: note, record: `{"image":{"cid":"` + blobCid + `","mimeType":"image/png"}}`, message: "Legacy blobs are not allowed (" + blobCid + ")"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			check := func(method string, r xres, message string) {
				t.Helper()
				if message != "" {
					expectMessage(t, r, 400, "InvalidRequest", message)
					return
				}
				res := mustOK(t, r).body
				if results, ok := res["results"].([]any); ok {
					res = results[0].(map[string]any)
				}
				if got, _ := res["validationStatus"].(string); got != tc.status {
					t.Errorf("%s: validationStatus %q, want %q", method, got, tc.status)
				}
			}
			fields := func(value string) string {
				s := fmt.Sprintf(`"collection":%q,%q:%s`, tc.collection, value, tc.record)
				if tc.rkey != "" {
					s += fmt.Sprintf(`,"rkey":%q`, tc.rkey)
				}
				return s
			}
			common := fmt.Sprintf(`"space":%q,"repo":%q`, sp, alice.did)
			if tc.validate != "" {
				common += `,"validate":` + tc.validate
			}
			check("createRecord", alice.post("com.atproto.space.createRecord", []byte(`{`+common+`,`+fields("record")+`}`)), tc.message)
			batch := tc.message
			if tc.batchMessage != "" {
				batch = tc.batchMessage
			}
			if tc.rkey != "" || tc.message != "" {
				check("applyWrites", alice.post("com.atproto.space.applyWrites", []byte(`{`+common+`,"writes":[{"$type":"com.atproto.space.applyWrites#create",`+fields("value")+`}]}`)), batch)
			}
			if tc.rkey != "" {
				check("putRecord", alice.post("com.atproto.space.putRecord", []byte(`{`+common+`,`+fields("record")+`}`)), tc.message)
			}
		})
	}

	t.Run("a legacy delete is not for spaces", func(t *testing.T) {
		expectErr(t, alice.post("com.atproto.space.applyWrites", map[string]any{"space": sp, "repo": alice.did, "writes": []any{
			map[string]any{"$type": "com.atproto.space.applyWrites#delete", "collection": "foo", "rkey": "x"},
		}}), 400, "InvalidRequest")
	})
}

// The whole body is turned into lexicon data before anything in it is used, and
// which record is bad decides nothing about who may write it.
func TestSpaceRecordCheckOrder(t *testing.T) {
	n := newSpaceNet(t)
	alice := n.newPDS().createActor("alice")
	sp := createSpace(t, alice, spaceOpts{})
	body := func(space, repo, record string) []byte {
		return []byte(fmt.Sprintf(`{"space":%q,"repo":%q,"collection":"com.example.note","rkey":"a","record":%s}`, space, repo, record))
	}
	for _, method := range []string{"com.atproto.space.createRecord", "com.atproto.space.putRecord"} {
		// Bad data is found before another's repo is refused.
		expectMessage(t, alice.post(method, body(sp, "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", `{"t":1.5}`)), 400, "InvalidRequest", "Invalid number (got 1.5)")
		// A record of the wrong type is only looked at once the repo is right.
		expectErr(t, alice.post(method, body(sp, "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", `{"$type":"com.example.other"}`)), 403, "Forbidden")
	}
	// Missing scope comes before a bad record, though the record is prepared
	// before the transaction that finds out which scope is needed.
	app := authOAuth(alice, "atproto space:com.example.group?action=update&collection=com.example.other")
	expectErr(t, app.post("com.atproto.space.putRecord", body(sp, alice.did, `{"$type":"com.example.other"}`)), 403, "")
}

// What a record's JSON holds is what is stored: the validator and the encoder
// agree on a repeated key.
func TestSpaceRecordRepeatedKey(t *testing.T) {
	n := newSpaceNet(t)
	alice := n.newPDS().createActor("alice")
	sp := createSpace(t, alice, spaceOpts{})
	raw := fmt.Sprintf(`{"space":%q,"repo":%q,"collection":"app.bsky.feed.post","record":{"text":5,"createdAt":"2026-12-17T00:00:00.000Z","text":"hi","Text":7}}`, sp, alice.did)
	r := mustOK(t, alice.post("com.atproto.space.createRecord", []byte(raw)))
	uri := r.str("uri")
	got := mustOK(t, alice.get("com.atproto.space.getRecord", map[string]string{"space": sp, "repo": alice.did, "collection": "app.bsky.feed.post", "rkey": uri[strings.LastIndex(uri, "/")+1:]}))
	value, _ := json.Marshal(got.body["value"])
	if string(value) != `{"$type":"app.bsky.feed.post","Text":7,"createdAt":"2026-12-17T00:00:00.000Z","text":"hi"}` {
		t.Errorf("stored %s", value)
	}
}
