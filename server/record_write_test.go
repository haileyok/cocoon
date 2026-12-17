package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
