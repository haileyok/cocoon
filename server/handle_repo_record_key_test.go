package server

import (
	"reflect"
	"strings"
	"testing"

	"github.com/jcalabro/atmos"
)

func TestRepoWriteRecordKeys(t *testing.T) {
	pds := newSpaceNet(t).newPDS()
	alice := pds.createActor("alice")
	const collection = "app.bsky.feed.post"
	firstKey := strings.Repeat("a", 512)
	batch := func(item map[string]any) xres {
		// Unvalidated, because the lexicon of a post wants a TID, and firstKey isn't
		// one: the batch must fail for item.
		return alice.post("com.atproto.repo.applyWrites", map[string]any{"repo": alice.did, "validate": false, "writes": []any{
			map[string]any{"$type": OpTypeCreate, "collection": collection, "rkey": firstKey, "value": postRecord("first")},
			item,
		}})
	}

	before := importState(t, pds.s, alice.did)
	for name, key := range map[string]any{
		"empty": "", "dot": ".", "dotdot": "..", "slash": "a/b", "too long": strings.Repeat("a", 513),
		"null": nil, "number": 42,
	} {
		for _, method := range []string{"createRecord", "putRecord", "deleteRecord"} {
			t.Run(method+"/"+name, func(t *testing.T) {
				body := map[string]any{"repo": alice.did, "collection": collection, "rkey": key}
				if method != "deleteRecord" {
					body["record"] = postRecord("single")
				}
				expectErr(t, alice.post("com.atproto.repo."+method, body), 400, "InvalidRequest")
			})
		}
		t.Run("applyWrites/"+name, func(t *testing.T) {
			expectErr(t, batch(map[string]any{
				"$type": OpTypeCreate, "collection": collection, "rkey": key, "value": postRecord("batch"),
			}), 400, "InvalidRequest")
		})
	}
	expectErr(t, alice.post("com.atproto.repo.createRecord", map[string]any{
		"repo": alice.did, "collection": 42, "record": postRecord("single"),
	}), 400, "InvalidRequest")
	for name, item := range map[string]map[string]any{
		"bad collection":     {"$type": OpTypeCreate, "collection": "bad/path", "value": postRecord("new")},
		"numeric collection": {"$type": OpTypeCreate, "collection": 42, "value": postRecord("new")},
		"no value":           {"$type": OpTypeCreate, "collection": collection},
		"update without key": {"$type": OpTypeUpdate, "collection": collection, "value": postRecord("edit")},
		"delete without key": {"$type": OpTypeDelete, "collection": collection},
		"bad update key":     {"$type": OpTypeUpdate, "collection": collection, "rkey": "..", "value": postRecord("edit")},
		"bad delete key":     {"$type": OpTypeDelete, "collection": collection, "rkey": ".."},
		"unknown action":     {"$type": "unknown", "collection": collection, "rkey": "other", "value": postRecord("new")},
	} {
		t.Run(name, func(t *testing.T) { expectErr(t, batch(item), 400, "InvalidRequest") })
	}
	if !reflect.DeepEqual(before, importState(t, pds.s, alice.did)) {
		t.Fatal("rejected write changed the repository")
	}

	// As in the reference: createRecord has no swapRecord, so one is ignored, and
	// an empty batch is accepted.
	mustOK(t, alice.post("com.atproto.repo.createRecord", map[string]any{
		"repo": alice.did, "collection": collection, "swapRecord": currentRoot(t, pds.s, alice.did).String(), "record": postRecord("swap"),
	}))
	mustOK(t, alice.post("com.atproto.repo.applyWrites", map[string]any{"repo": alice.did, "writes": []any{}}))

	single := mustOK(t, alice.post("com.atproto.repo.createRecord", map[string]any{
		"repo": alice.did, "collection": collection, "record": postRecord("single"),
	}))
	results := mustOK(t, batch(map[string]any{"$type": OpTypeCreate, "collection": collection, "value": postRecord("batch")})).list("results")
	prefix := "at://" + alice.did + "/" + collection + "/"
	if len(results) != 2 || results[0]["uri"] != prefix+firstKey {
		t.Fatalf("unexpected batch results: %v", results)
	}
	batchURI, _ := results[1]["uri"].(string)
	if batchURI == single.str("uri") {
		t.Fatal("creates reused a generated key")
	}
	for _, uri := range []string{single.str("uri"), batchURI} {
		key, ok := strings.CutPrefix(uri, prefix)
		if _, err := atmos.ParseTID(key); !ok || err != nil {
			t.Fatalf("expected a generated record key in %q", uri)
		}
	}

	alice.oauth = pds.newOAuthSession(alice, "atproto")
	item := map[string]any{"$type": OpTypeCreate, "collection": collection, "rkey": "..", "value": postRecord("new")}
	expectErr(t, batch(item), 400, "InvalidRequest")
	item["rkey"] = "valid"
	expectErr(t, batch(item), 403, "ScopeMissingError")
}
