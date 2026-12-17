package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/models"
)

// recordWriteServer is a routed server with one account that has a repo, for
// tests that go through the record write endpoints.
type recordWriteServer struct {
	*Server
	acct  *testAccount
	token string
}

func newRecordWriteServer(t *testing.T) *recordWriteServer {
	t.Helper()
	s, acct := blobVerifyServer(t)
	sess, err := s.createSession(t.Context(), &mustRepoActor(t, s, acct.Did).Repo)
	if err != nil {
		t.Fatal(err)
	}
	return &recordWriteServer{Server: s, acct: acct, token: sess.AccessToken}
}

// post sends a raw JSON body to com.atproto.repo.<method>. $DID in the body
// stands for the account's DID.
func (s *recordWriteServer) post(t *testing.T, method, body string) (int, map[string]any) {
	t.Helper()
	w := httptest.NewRecorder()
	r, err := http.NewRequest("POST", "/xrpc/com.atproto.repo."+method, strings.NewReader(strings.ReplaceAll(body, "$DID", s.acct.Did)))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+s.token)
	s.echo.ServeHTTP(w, r)
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%s: %d with body %q: %v", method, w.Code, w.Body, err)
	}
	return w.Code, out
}

func (s *recordWriteServer) records(t *testing.T) []models.Record {
	t.Helper()
	return storedRecords(t, s.Server, s.acct.Did)
}

func storedRecords(t *testing.T, s *Server, did string) []models.Record {
	t.Helper()
	var records []models.Record
	if err := s.db.Client().Where("did = ?", did).Order("nsid, rkey").Find(&records).Error; err != nil {
		t.Fatal(err)
	}
	return records
}

// A JSON integer above 2^53-1 cannot be read exactly by JavaScript clients or
// by a float64. It used to be rounded and stored: the record kept a number
// the user never wrote.
func TestWritesRefuseUnsafeIntegers(t *testing.T) {
	s := newRecordWriteServer(t)
	for _, n := range []string{"9007199254740992", "9007199254740993", "-9007199254740993", "10000000000000000000", "1e300"} {
		record := `{"$type":"com.example.foo","a":` + n + `}`
		for method, body := range map[string]string{
			"createRecord": `{"repo":"$DID","collection":"com.example.foo","record":` + record + `}`,
			"putRecord":    `{"repo":"$DID","collection":"com.example.foo","rkey":"x","record":` + record + `}`,
			"applyWrites":  `{"repo":"$DID","writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"com.example.foo","value":` + record + `}]}`,
		} {
			code, out := s.post(t, method, body)
			if code != 400 || out["error"] != "InvalidRequest" {
				t.Errorf("%s with %s: %d %v, want 400 InvalidRequest", method, n, code, out)
			}
		}
	}
	if records := s.records(t); len(records) != 0 {
		v, _ := lexdata.DecodeStoredRecord(records[0].Value)
		t.Fatalf("%d records were stored, the first as %v", len(records), v)
	}
	if code, out := s.post(t, "createRecord", `{"repo":"$DID","collection":"com.example.foo","record":{"a":9007199254740991,"b":-9007199254740991}}`); code != 200 {
		t.Fatalf("largest safe integers: %d %v", code, out)
	}
	v, err := lexdata.DecodeStoredRecord(s.records(t)[0].Value)
	if err != nil || v["a"] != int64(9007199254740991) || v["b"] != int64(-9007199254740991) {
		t.Fatalf("stored %v, %v", v, err)
	}
}

func recordJSON(t *testing.T, m MarshalableMap) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Data that breaks the atproto data model is the client's mistake. It used to
// answer 500, which clients retry.
func TestWritesRefuseInvalidRecordData(t *testing.T) {
	s := newRecordWriteServer(t)
	for value, want := range map[string]string{
		`1.5`:                       "Invalid number (got 1.5)",
		`9007199254740993`:          "Invalid number (got 9007199254740992)",
		`{"$link":"nope"}`:          "Invalid $link object",
		`{"$bytes":"!"}`:            "Invalid $bytes object",
		`{"$type":""}`:              "Empty $type property",
		`{"$type":7}`:               "Invalid $type property (number)",
		`{"$type":"blob","size":1}`: "Invalid blob object",
		`{"__proto__":1}`:           `Forbidden "__proto__" key`,
		strings.Repeat("[", 257) + strings.Repeat("]", 257):                                            "Input is too deeply nested",
		`{"cid":"bafkreib62fj4jugyx3jvpbv4sxllo5y2lviq66gffmkuqs3bhakpexrlam","mimeType":"image/png"}`: "Legacy blobs are not allowed (bafkreib62fj4jugyx3jvpbv4sxllo5y2lviq66gffmkuqs3bhakpexrlam)",
	} {
		record := `{"a":` + value + `}`
		for method, body := range map[string]string{
			"createRecord": `{"repo":"$DID","collection":"com.example.foo","record":` + record + `}`,
			"putRecord":    `{"repo":"$DID","collection":"com.example.foo","rkey":"x","record":` + record + `}`,
			"applyWrites":  `{"repo":"$DID","writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"com.example.foo","value":` + record + `}]}`,
		} {
			code, out := s.post(t, method, body)
			if code != 400 || out["error"] != "InvalidRequest" || out["message"] != want {
				t.Errorf("%s with %.60s: %d %v, want 400 %q", method, value, code, out, want)
			}
		}
	}
	if n := len(s.records(t)); n != 0 {
		t.Fatalf("%d records were stored", n)
	}
}

// Values the reference accepts must be stored, and be readable in every way:
// by getRecord, in a getRepo export, and by the next write.
func TestWritesAcceptUnusualRecordData(t *testing.T) {
	s := newRecordWriteServer(t)
	nested := strings.Repeat("[", 256) + strings.Repeat("]", 256)
	for i, tc := range []struct{ in, want string }{
		{`{"$bytes":"aGk="}`, `{"$bytes":"aGk"}`},
		{`{"$bytes":"aGk"}`, `{"$bytes":"aGk"}`},
		{nested, nested},
		{`{"cid":"nope","mimeType":"image/png"}`, `{"cid":"nope","mimeType":"image/png"}`},
		{`"\ud800"`, `"\ufffd"`},
		{`1e3`, `1000`},
	} {
		rkey := fmt.Sprintf("r%d", i)
		code, out := s.post(t, "createRecord", `{"repo":"$DID","collection":"com.example.foo","rkey":"`+rkey+`","record":{"a":`+tc.in+`}}`)
		if code != 200 {
			t.Errorf("%.60s: %d %v", tc.in, code, out)
			continue
		}
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, httptest.NewRequest("GET", "/xrpc/com.atproto.repo.getRecord?repo="+s.acct.Did+"&collection=com.example.foo&rkey="+rkey, nil))
		var got struct {
			Cid   string
			Value struct{ A any }
		}
		var want any
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || json.Unmarshal([]byte(tc.want), &want) != nil {
			t.Fatalf("getRecord: %d %s", w.Code, w.Body)
		}
		if w.Code != 200 || got.Cid != out["cid"] || !reflect.DeepEqual(got.Value.A, want) {
			t.Errorf("%.60s: read back as %d %.300s", tc.in, w.Code, w.Body)
		}
	}
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, httptest.NewRequest("GET", "/xrpc/com.atproto.sync.getRepo?did="+s.acct.Did, nil))
	if w.Code != 200 {
		t.Fatalf("getRepo: %d", w.Code)
	}
}

func TestWritesRefuseBadRecordKeys(t *testing.T) {
	s := newRecordWriteServer(t)
	slur, err := base64.StdEncoding.DecodeString("bi1pLmdfZ2Vycw==")
	if err != nil {
		t.Fatal(err)
	}
	for rkey, want := range map[string]string{
		".":                      "Invalid record key",
		"..":                     "Invalid record key",
		"":                       "Invalid record key",
		"a/b":                    "Invalid record key",
		strings.Repeat("a", 513): "string too big (maximum 512, got 513) at $",
		string(slur):             "Unacceptable slur in record key",
	} {
		for method, body := range map[string]string{
			"createRecord": `{"repo":"$DID","collection":"com.example.foo","rkey":"` + rkey + `","record":{}}`,
			"applyWrites":  `{"repo":"$DID","writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"com.example.foo","rkey":"` + rkey + `","value":{}}]}`,
		} {
			code, out := s.post(t, method, body)
			if msg, _ := out["message"].(string); code != 400 || out["error"] != "InvalidRequest" || !strings.HasPrefix(msg, want) {
				t.Errorf("%s with %.20q: %d %.200v, want 400 %q", method, rkey, code, out, want)
			}
		}
	}
	if code, out := s.post(t, "putRecord", `{"repo":"$DID","collection":"com.example.foo","rkey":"`+string(slur)+`","record":{}}`); code != 400 || out["message"] != "Unacceptable slur in record key" {
		t.Errorf("putRecord with a slur: %d %v", code, out)
	}
	if n := len(s.records(t)); n != 0 {
		t.Fatalf("%d records were stored", n)
	}
	// Records that already have such a key stay deletable.
	mustApply(t, s.Server, s.acct.Did, Op{Type: OpTypeCreate, Collection: "com.example.foo", Rkey: strPtr(string(slur)), Record: &MarshalableMap{}})
	if code, out := s.post(t, "deleteRecord", `{"repo":"$DID","collection":"com.example.foo","rkey":"`+string(slur)+`"}`); code != 200 || len(s.records(t)) != 0 {
		t.Fatalf("deleting it: %d %v", code, out)
	}
}

// repoWrites is one request to each write endpoint, with $REPO for repo.
func repoWrites(repo string) map[string]string {
	out := map[string]string{}
	for method, body := range map[string]string{
		"createRecord": `{"repo":"$REPO","collection":"com.example.foo","record":{}}`,
		"putRecord":    `{"repo":"$REPO","collection":"com.example.foo","rkey":"x","record":{}}`,
		"deleteRecord": `{"repo":"$REPO","collection":"com.example.foo","rkey":"x"}`,
		"applyWrites":  `{"repo":"$REPO","writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"com.example.foo","value":{}}]}`,
	} {
		out[method] = strings.ReplaceAll(body, "$REPO", repo)
	}
	return out
}

// The lexicon allows a handle wherever it takes a repo.
func TestWritesTakeHandleAsRepo(t *testing.T) {
	s := newRecordWriteServer(t)
	handle := mustRepoActor(t, s.Server, s.acct.Did).Handle
	for _, repo := range []string{handle, strings.ToUpper(handle)} {
		for method, body := range repoWrites(repo) {
			code, out := s.post(t, method, body)
			if code != 200 {
				t.Errorf("%s with repo %s: %d %v", method, repo, code, out)
			}
			if uri, ok := out["uri"].(string); ok && !strings.HasPrefix(uri, "at://"+s.acct.Did+"/") {
				t.Errorf("%s with repo %s: uri %s", method, repo, uri)
			}
		}
	}
}

func TestWritesToAnotherRepo(t *testing.T) {
	s := newRecordWriteServer(t)
	other := s.createTestAccount(t, "other.pds.test")
	down := s.createTestAccount(t, "down.pds.test")
	off := s.createTestAccount(t, "off.pds.test")
	if err := s.db.Client().Exec("UPDATE repos SET takedown_ref = 'x' WHERE did = ?", down.Did).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Client().Exec("UPDATE repos SET deactivated = true WHERE did = ?", off.Did).Error; err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		repo, name, message string
		code                int
	}{
		{other.Did, "AuthenticationRequired", "Authentication Required", 401},
		{"other.pds.test", "AuthenticationRequired", "Authentication Required", 401},
		{"did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "AccountNotFound", "Account not found", 403},
		{"nobody.pds.test", "AccountNotFound", "Account not found", 403},
		{down.Did, "AccountTakedown", "Account has been taken down", 401},
		{off.Did, "AccountDeactivated", "Account is deactivated", 401},
		{"nope", "InvalidRequest", `Invalid AT identifier (got "nope") at $.repo`, 400},
	} {
		for method, body := range repoWrites(tc.repo) {
			code, out := s.post(t, method, body)
			if code != tc.code || out["error"] != tc.name || out["message"] != tc.message {
				t.Errorf("%s with repo %s: %d %v, want %d %s %q", method, tc.repo, code, out, tc.code, tc.name, tc.message)
			}
		}
	}
	var n int64
	if err := s.db.Client().Model(&models.Record{}).Count(&n).Error; err != nil || n != 0 {
		t.Fatalf("%d records written, %v", n, err)
	}
	// Moving an account in relies on writing while it is deactivated.
	if err := s.db.Client().Exec("UPDATE repos SET deactivated = true WHERE did = ?", s.acct.Did).Error; err != nil {
		t.Fatal(err)
	}
	for method, body := range repoWrites(s.acct.Did) {
		if code, out := s.post(t, method, body); code != 200 {
			t.Errorf("%s on the caller's own deactivated repo: %d %v", method, code, out)
		}
	}
}

// swapRecord is no parameter of createRecord. It must not turn the create
// into an overwrite.
func TestCreateRecordIgnoresSwapRecord(t *testing.T) {
	s := newRecordWriteServer(t)
	body := `{"repo":"$DID","collection":"com.example.foo","rkey":"x","record":{"n":1}}`
	code, first := s.post(t, "createRecord", body)
	if code != 200 {
		t.Fatalf("create: %d %v", code, first)
	}
	cid := first["cid"].(string)
	code, out := s.post(t, "createRecord", `{"repo":"$DID","collection":"com.example.foo","rkey":"x","record":{"n":2},"swapRecord":"`+cid+`"}`)
	if code != 400 || out["error"] != "InvalidRequest" {
		t.Errorf("create over a record: %d %v, want 400 InvalidRequest", code, out)
	}
	code, out = s.post(t, "createRecord", `{"repo":"$DID","collection":"com.example.foo","rkey":"y","record":{"n":2},"swapRecord":"`+cid+`"}`)
	if code != 200 {
		t.Errorf("create with a swapRecord: %d %v, want 200", code, out)
	}
}

// A failed swap says where the repository or record is now.
func TestSwapErrorsNameTheCurrentCid(t *testing.T) {
	s := newRecordWriteServer(t)
	code, out := s.post(t, "putRecord", `{"repo":"$DID","collection":"com.example.foo","rkey":"x","record":{"n":1}}`)
	if code != 200 {
		t.Fatalf("create: %d %v", code, out)
	}
	record := out["cid"].(string)
	head := out["commit"].(map[string]any)["cid"].(string)
	stale := "bafyreib2ekdbxphlgskkbpgagdgnlyf7f2bz4fnjslttpuo3tta5ijjsle"
	const at = `{"repo":"$DID","collection":"com.example.foo","rkey":`
	for _, tc := range []struct{ name, method, body, want string }{
		{"put commit", "putRecord", at + `"x","record":{"n":2},"swapCommit":"` + stale + `"}`, "Commit was at " + head},
		{"put record", "putRecord", at + `"x","record":{"n":2},"swapRecord":"` + stale + `"}`, "Record was at " + record},
		{"put record expected none", "putRecord", at + `"x","record":{"n":2},"swapRecord":null}`, "Record was at " + record},
		{"put no record", "putRecord", at + `"y","record":{"n":2},"swapRecord":"` + stale + `"}`, "Record was at null"},
		{"put both", "putRecord", at + `"x","record":{"n":2},"swapRecord":"` + stale + `","swapCommit":"` + stale + `"}`, "Commit was at " + head},
		{"delete commit", "deleteRecord", at + `"x","swapCommit":"` + stale + `"}`, "Commit was at " + head},
		{"delete record", "deleteRecord", at + `"x","swapRecord":"` + stale + `"}`, "Record was at " + record},
		{"create commit", "createRecord", at + `"y","record":{},"swapCommit":"` + stale + `"}`, "Commit was at " + head},
		{"batch commit", "applyWrites", `{"repo":"$DID","writes":[{"$type":"com.atproto.repo.applyWrites#delete","collection":"com.example.foo","rkey":"x"}],"swapCommit":"` + stale + `"}`, "Commit was at " + head},
	} {
		if code, out := s.post(t, tc.method, tc.body); code != 400 || out["error"] != "InvalidSwap" || out["message"] != tc.want {
			t.Errorf("%s: %d %v, want 400 InvalidSwap %q", tc.name, code, out, tc.want)
		}
	}
}

// A put of the record that is there, or a delete of one that is not, succeeds
// without a commit even if a swap would fail: it is what a client sees when it
// retries a write whose answer it lost.
func TestUnchangedWritesIgnoreSwaps(t *testing.T) {
	s := newRecordWriteServer(t)
	const at = `{"repo":"$DID","collection":"com.example.foo","rkey":`
	if code, out := s.post(t, "putRecord", at+`"x","record":{"n":1}}`); code != 200 {
		t.Fatalf("create: %d %v", code, out)
	}
	head := mustRepoActor(t, s.Server, s.acct.Did).Repo.Root
	stale := `"bafyreib2ekdbxphlgskkbpgagdgnlyf7f2bz4fnjslttpuo3tta5ijjsle"`
	for _, swap := range []string{`"swapCommit":` + stale, `"swapRecord":` + stale, `"swapCommit":` + stale + `,"swapRecord":` + stale} {
		for method, body := range map[string]string{
			"putRecord":    at + `"x","record":{"n":1},` + swap + `}`,
			"deleteRecord": at + `"absent",` + swap + `}`,
		} {
			if code, out := s.post(t, method, body); code != 200 || out["commit"] != nil {
				t.Errorf("%s with %s: %d %v, want 200 without a commit", method, swap, code, out)
			}
		}
	}
	if code, out := s.post(t, "putRecord", at+`"x","record":{"n":1},"swapRecord":null}`); code != 200 || out["commit"] != nil {
		t.Errorf("put with a null swapRecord: %d %v, want 200 without a commit", code, out)
	}
	if got := mustRepoActor(t, s.Server, s.acct.Did).Repo.Root; !bytes.Equal(got, head) {
		t.Error("a no-op moved the head")
	}
}

// A #commit over 2 MB is one a relay drops. Deleting big records must work
// all the same.
func TestCommitSizeLimit(t *testing.T) {
	s := newSubscribeTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	big := func(rkey string) Op {
		return Op{Type: OpTypeCreate, Collection: "com.example.foo", Rkey: &rkey, Record: &MarshalableMap{"text": strings.Repeat(rkey, 700_000)}}
	}
	mustApply(t, s, acct.Did, big("a"), big("b"))
	mustApply(t, s, acct.Did, big("c"), big("d"))

	before := importState(t, s, acct.Did)
	_, err := s.repoman.applyWrites(t.Context(), mustRepoActor(t, s, acct.Did).Repo, []Op{big("e"), big("f"), big("g")}, nil, nil)
	if err == nil || err.Error() != "Too many writes. Max event size: 2MB" {
		t.Fatalf("2.1 MB of records: %v", err)
	}
	if !reflect.DeepEqual(importState(t, s, acct.Did), before) {
		t.Fatal("the refused batch changed the repository")
	}

	del := func(rkey string) Op { return Op{Type: OpTypeDelete, Collection: "com.example.foo", Rkey: &rkey} }
	evt, _ := applyCapture(t, s, acct, del("a"), del("b"), del("c"), big("h"))
	if len(evt.Ops) != 4 || len(evt.Blocks) > 2_000_000 {
		t.Fatalf("%d ops in %d bytes", len(evt.Ops), len(evt.Blocks))
	}
	var left []string
	for _, r := range storedRecords(t, s, acct.Did) {
		left = append(left, r.Rkey)
	}
	if !slices.Equal(left, []string{"d", "h"}) {
		t.Fatalf("records left: %v", left)
	}
}

// Bodies are judged by the methods' lexicons, with the reference's messages.
// These are its answers to the same requests.
func TestRecordWriteBodies(t *testing.T) {
	s := newRecordWriteServer(t)
	create := func(rest string) string {
		return `{"repo":"$DID","collection":"com.example.foo","rkey":"x",` + rest + `}`
	}
	write := func(w string) string { return `{"repo":"$DID","writes":[` + w + `]}` }
	const actions = `"com.atproto.repo.applyWrites#create", "com.atproto.repo.applyWrites#update" or "com.atproto.repo.applyWrites#delete"`
	for _, tc := range []struct{ method, body, want string }{
		{"createRecord", create(`"record":1`), "Expected object value type (got 1) at $.record"},
		{"createRecord", create(`"record":{},"validate":"x"`), `Expected boolean value type (got "x") at $.validate`},
		{"createRecord", create(`"record":{},"validate":null`), `Expected boolean value type (got null) at $.validate`},
		{"createRecord", create(`"record":{},"rkey":null`), `Expected string value type (got null) at $.rkey`},
		{"createRecord", create(`"Record":{}`), `Missing required key "record" at $`},
		{"createRecord", create(`"record":{},"swapCommit":""`), `Invalid CID string (got "") at $.swapCommit`},
		{"createRecord", create(`"record":{"a":1.5},"repo":"nope"`), `Invalid number (got 1.5)`},
		{"putRecord", create(`"record":{},"repo":"did:"`), `Invalid AT identifier (got "did:") at $.repo`},
		{"putRecord", create(`"record":{},"collection":"foo"`), `Invalid NSID (got "foo") at $.collection`},
		{"deleteRecord", create(`"rkey":"."`), `Invalid record key (got ".") at $.rkey`},
		{"applyWrites", `{"repo":"$DID"}`, `Missing required key "writes" at $`},
		{"applyWrites", write(`{"$type":"#create"}`), `Expected one of ` + actions + ` (got "#create") at $.writes[0].$type`},
		{"applyWrites", write(`{"$type":null}`), `Invalid $type property (object)`},
		{"applyWrites", write(`{"$type":"com.atproto.repo.applyWrites#create","collection":"com.example.foo"}`), `Missing required key "value" at $.writes[0]`},
		{"applyWrites", write(`{"$type":"com.atproto.repo.applyWrites#delete","collection":"foo","rkey":"x"},{"$type":"com.atproto.repo.applyWrites#delete","collection":"a b","rkey":"x"}`), `Invalid NSID (got "a b") at $.writes[1].collection`},
	} {
		if code, out := s.post(t, tc.method, tc.body); code != 400 || out["error"] != "InvalidRequest" || out["message"] != tc.want {
			t.Errorf("%s %s:\n%d %v, want\n400 %s", tc.method, tc.body, code, out, tc.want)
		}
	}
	if n := len(s.records(t)); n != 0 {
		t.Fatalf("%d records were stored", n)
	}
}
