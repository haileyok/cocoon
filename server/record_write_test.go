package server

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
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
	var records []models.Record
	if err := s.db.Client().Where("did = ?", s.acct.Did).Order("nsid, rkey").Find(&records).Error; err != nil {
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
		strings.Repeat("a", 513): "Invalid record key",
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
