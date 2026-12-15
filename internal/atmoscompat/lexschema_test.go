package atmoscompat

// Step 7: lexicon schema decoding (internal/lexschema, copied from indigo)
// against indigo's atproto/lexicon. Lexicon resolution decodes a resolved
// document into SchemaFile and requires its main definition to be a
// permission-set; checkResolvedLexicon runs SchemaPermissionSet.CheckSchema.

import (
	"bytes"
	"encoding/json"
	"fmt"
	mrand "math/rand"
	"sort"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/lexicon"
	"github.com/haileyok/cocoon/internal/lexschema"
)

// lexiconCorpus returns lexicon documents: indigo's interop fixtures and
// catalog, and every lexicon in its tree.
func lexiconCorpus(t *testing.T) [][]byte {
	t.Helper()
	var docs [][]byte
	for _, path := range indigoTestdata(t, "atproto/lexicon/testdata", ".json") {
		raw := readFile(t, path)
		if strings.HasSuffix(path, "lexicon-valid.json") || strings.HasSuffix(path, "lexicon-invalid.json") {
			var cases []struct {
				Lexicon json.RawMessage `json:"lexicon"`
			}
			if err := json.Unmarshal(raw, &cases); err != nil {
				t.Fatal(err)
			}
			for _, c := range cases {
				docs = append(docs, c.Lexicon)
			}
			continue
		}
		if strings.Contains(path, "record-data") {
			continue
		}
		docs = append(docs, raw)
	}
	for _, path := range indigoTestdata(t, "lexicons", ".json") {
		docs = append(docs, readFile(t, path))
	}
	return docs
}

// permissionSetCorpus builds permission-set documents across the fields
// CheckSchema reads.
func permissionSetCorpus() [][]byte {
	langs := []map[string]string{nil, {"en": "x"}, {"en-US": "x", "ja": "y"}, {"": "x"}, {"EN": "x"}, {"i-klingon": "x"}, {"jaja": "x"}, {"ja-K": "x"}, {"x-private": "x"}}
	perms := []any{
		map[string]any{"type": "permission", "resource": "repo", "collection": []string{"com.example.record"}, "action": []string{"create"}},
		map[string]any{"type": "permission", "resource": "repo", "collection": []string{"*"}},
		map[string]any{"type": "permission", "resource": "repo", "collection": []string{"not an nsid"}},
		map[string]any{"type": "permission", "resource": "repo", "collection": []string{"com.example.record"}, "action": []string{"manage"}},
		map[string]any{"type": "permission", "resource": "repo"},
		map[string]any{"type": "permission", "resource": "rpc", "lxm": []string{"com.example.call"}, "inheritAud": true},
		map[string]any{"type": "permission", "resource": "rpc", "lxm": []string{"*"}, "aud": "*"},
		map[string]any{"type": "permission", "resource": "rpc", "lxm": []string{"com.example.call"}, "aud": "did:web:svc.example.com#svc"},
		map[string]any{"type": "permission", "resource": "rpc", "lxm": []string{"com.example.call"}},
		map[string]any{"type": "permission", "resource": "blob", "accept": []string{"*/*"}},
		map[string]any{"type": "permission", "resource": "space", "spaceType": "com.example.group", "collection": []string{"com.example.record"}},
		map[string]any{"type": "perm", "resource": "repo", "collection": []string{"com.example.record"}},
		map[string]any{"type": "permission", "resource": "repo", "collection": "com.example.record"},
		"not an object",
	}
	var docs [][]byte
	for i, tl := range langs {
		for j, dl := range langs {
			for k := range perms {
				main := map[string]any{"type": "permission-set", "title": "T", "detail": "D", "permissions": []any{perms[k], perms[(k+i+j)%len(perms)]}}
				if tl != nil {
					main["title:lang"] = tl
				}
				if dl != nil {
					main["detail:lang"] = dl
				}
				doc, _ := json.Marshal(map[string]any{"$type": "com.atproto.lexicon.schema", "lexicon": 1, "id": "com.example.perms", "defs": map[string]any{"main": main}})
				docs = append(docs, doc)
			}
		}
	}
	return docs
}

func TestLexiconSchemaDecodingMatchesIndigo(t *testing.T) {
	docs := append(lexiconCorpus(t), permissionSetCorpus()...)
	ok, failed, sets := 0, 0, 0
	for i, doc := range docs {
		a, b, c := compareLexicon(t, fmt.Sprintf("doc %d", i), doc)
		ok, failed, sets = ok+a, failed+b, sets+c
	}
	t.Logf("%d documents: %d decode, %d refused, %d permission sets", len(docs), ok, failed, sets)
	if ok < 300 || failed < 5 || sets < 100 {
		t.Fatalf("corpus too thin: %d decode, %d refused, %d permission sets", ok, failed, sets)
	}
}

// Random type-changing mutations anywhere in each document.
func TestLexiconSchemaMutationsMatchIndigo(t *testing.T) {
	docs := append(lexiconCorpus(t), permissionSetCorpus()...)
	rng := mrand.New(mrand.NewSource(3))
	replacements := []any{"x", 1, 1.5, -1, true, nil, []any{}, map[string]any{}, map[string]any{"type": "string"}, map[string]any{"type": "bogus"}, map[string]any{"type": "permission-set", "permissions": []any{}}, []any{"en"}, "permission-set", "com.example.x"}
	ok, failed := 0, 0
	for i := 0; i < 20000; i++ {
		var v any
		if err := json.Unmarshal(docs[rng.Intn(len(docs))], &v); err != nil {
			continue
		}
		v = mutateJSON(rng, v, replacements[rng.Intn(len(replacements))])
		doc, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		a, b, _ := compareLexicon(t, fmt.Sprintf("mutation %d", i), doc)
		ok, failed = ok+a, failed+b
	}
	t.Logf("mutations: %d decode, %d refused by both", ok, failed)
	if ok == 0 || failed == 0 {
		t.Fatal("mutation corpus is one-sided")
	}
}

// Every node of a sample of documents, replaced by every replacement value.
func TestLexiconSchemaExhaustiveMutationsMatchIndigo(t *testing.T) {
	docs := lexiconCorpus(t)
	sets := permissionSetCorpus()
	rng := mrand.New(mrand.NewSource(5))
	sample := docs[:0:0]
	for i := 0; i < 150; i++ {
		sample = append(sample, docs[rng.Intn(len(docs))])
	}
	for i := 0; i < 10; i++ {
		sample = append(sample, sets[rng.Intn(len(sets))])
	}
	// Every definition type with every field set, so each field's JSON type
	// is exercised.
	sample = append(sample, []byte(kitchenSinkLexicon))
	replacements := []any{"x", 1, 1.5, -1, true, nil, []any{}, map[string]any{}, map[string]any{"type": "string"}, []any{"en"}}
	total := 0
	for _, doc := range sample {
		var probe any
		if err := json.Unmarshal(doc, &probe); err != nil || countJSONNodes(probe) > 150 {
			continue
		}
		for node := 0; node < countJSONNodes(probe); node++ {
			for _, r := range replacements {
				var v any
				_ = json.Unmarshal(doc, &v)
				n := node
				v = replaceJSONNode(v, &n, r)
				out, err := json.Marshal(v)
				if err != nil {
					t.Fatal(err)
				}
				compareLexicon(t, fmt.Sprintf("node %d -> %v", node, r), out)
				total++
			}
		}
	}
	t.Logf("%d exhaustive mutations", total)
}

func countJSONNodes(v any) int {
	n := 1
	switch x := v.(type) {
	case map[string]any:
		for _, c := range x {
			n += countJSONNodes(c)
		}
	case []any:
		for _, c := range x {
			n += countJSONNodes(c)
		}
	}
	return n
}

// replaceJSONNode replaces the *n'th node in a sorted pre-order walk.
func replaceJSONNode(v any, n *int, r any) any {
	if *n == 0 {
		*n = -1
		return r
	}
	*n--
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if *n < 0 {
				break
			}
			x[k] = replaceJSONNode(x[k], n, r)
		}
	case []any:
		for i := range x {
			if *n < 0 {
				break
			}
			x[i] = replaceJSONNode(x[i], n, r)
		}
	}
	return v
}

// mutateJSON replaces one randomly chosen node (possibly the root) with r.
func mutateJSON(rng *mrand.Rand, v any, r any) any {
	switch x := v.(type) {
	case map[string]any:
		if len(x) == 0 || rng.Intn(4) == 0 {
			return r
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		// Map order is random; sort for a reproducible seed.
		sort.Strings(keys)
		k := keys[rng.Intn(len(keys))]
		x[k] = mutateJSON(rng, x[k], r)
		return x
	case []any:
		if len(x) == 0 || rng.Intn(4) == 0 {
			return r
		}
		j := rng.Intn(len(x))
		x[j] = mutateJSON(rng, x[j], r)
		return x
	default:
		return r
	}
}

// compareLexicon reports (decoded, refused, permission set) as 0/1 counts.
func compareLexicon(t *testing.T, name string, doc []byte) (int, int, int) {
	t.Helper()
	var isf lexicon.SchemaFile
	var csf lexschema.SchemaFile
	ierr := json.Unmarshal(doc, &isf)
	cerr := json.Unmarshal(doc, &csf)
	if (ierr == nil) != (cerr == nil) {
		t.Errorf("%s: decode indigo err=%v, cocoon err=%v\n%s", name, ierr, cerr, doc)
		return 0, 0, 0
	}
	if ierr != nil {
		return 0, 1, 0
	}
	ij, err1 := json.Marshal(isf)
	cj, err2 := json.Marshal(csf)
	if err1 != nil || err2 != nil || !bytes.Equal(ij, cj) {
		t.Errorf("%s: decoded differently\nindigo %s (%v)\ncocoon %s (%v)", name, ij, err1, cj, err2)
	}
	ips, iok := isf.Defs["main"].Inner.(lexicon.SchemaPermissionSet)
	cps, cok := csf.Defs["main"].Inner.(lexschema.SchemaPermissionSet)
	if iok != cok {
		t.Errorf("%s: main is a permission-set: indigo %v, cocoon %v", name, iok, cok)
		return 1, 0, 0
	}
	if !iok {
		return 1, 0, 0
	}
	ierr, cerr = ips.CheckSchema(), cps.CheckSchema()
	if (ierr == nil) != (cerr == nil) {
		t.Errorf("%s: CheckSchema indigo err=%v, cocoon err=%v\n%s", name, ierr, cerr, doc)
	}
	// checkResolvedLexicon checks the metadata alone.
	ips.Permissions, cps.Permissions = nil, nil
	ierr, cerr = ips.CheckSchema(), cps.CheckSchema()
	if (ierr == nil) != (cerr == nil) {
		t.Errorf("%s: metadata CheckSchema indigo err=%v, cocoon err=%v\n%s", name, ierr, cerr, doc)
	}
	return 1, 0, 1
}

const kitchenSinkLexicon = `{
  "lexicon": 1, "id": "com.example.sink", "description": "d",
  "defs": {
    "main": {"type": "record", "description": "d", "key": "tid", "record": {"type": "object", "description": "d", "required": ["a"], "nullable": ["b"], "properties": {
      "a": {"type": "string", "description": "d", "format": "uri", "minLength": 1, "maxLength": 2, "minGraphemes": 1, "maxGraphemes": 2, "knownValues": ["x"], "enum": ["x"], "default": "x", "const": "x"},
      "b": {"type": "integer", "description": "d", "minimum": 1, "maximum": 2, "enum": [1], "default": 1, "const": 1},
      "c": {"type": "boolean", "description": "d", "default": true, "const": true},
      "d": {"type": "bytes", "description": "d", "minLength": 1, "maxLength": 2},
      "e": {"type": "cid-link", "description": "d"},
      "f": {"type": "array", "description": "d", "items": {"type": "unknown", "description": "d"}, "minLength": 1, "maxLength": 2},
      "g": {"type": "blob", "description": "d", "accept": ["image/*"], "maxSize": 1},
      "h": {"type": "ref", "description": "d", "ref": "#tok"},
      "i": {"type": "union", "description": "d", "refs": ["#tok"], "closed": true}
    }}},
    "tok": {"type": "token", "description": "d"},
    "q": {"type": "query", "description": "d", "parameters": {"type": "params", "description": "d", "required": ["p"], "properties": {"p": {"type": "string"}}}, "output": {"description": "d", "encoding": "application/json", "schema": {"type": "object", "properties": {}}}, "errors": [{"name": "E", "description": "d"}]},
    "p": {"type": "procedure", "description": "d", "input": {"encoding": "application/json"}, "output": {"encoding": "application/json"}, "errors": [{"name": "E"}]},
    "s": {"type": "subscription", "description": "d", "parameters": {"type": "params", "properties": {}}, "message": {"description": "d", "schema": {"type": "union", "refs": ["#tok"]}}},
    "ps": {"type": "permission-set", "description": "d", "title": "t", "title:lang": {"en": "t"}, "detail": "d", "detail:lang": {"en": "d"}, "permissions": [
      {"type": "permission", "description": "d", "resource": "rpc", "collection": ["com.example.x"], "action": ["create"], "lxm": ["com.example.x"], "aud": "*", "inheritAud": false}
    ]}
  }
}`
