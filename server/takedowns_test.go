package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/cbor"
)

// memoryS3 is a bucket that objects can be put in, copied, listed and deleted.
type memoryS3 struct {
	mu      sync.Mutex
	objects map[string]string
	broken  bool // answers every request with an error
}

func newMemoryS3(t *testing.T, s *Server) *memoryS3 {
	isolateAWSEnv(t)
	m := &memoryS3{objects: map[string]string{}}
	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)
	t.Cleanup(s.spaceJobs.wg.Wait)
	s.s3Config = &S3Config{BlobstoreEnabled: true, Endpoint: srv.URL, Bucket: "bucket", Region: "us-east-1", AccessKey: "k", SecretKey: "s"}
	return m
}

func (m *memoryS3) keys() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Sorted(maps.Keys(m.objects))
}

func (m *memoryS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fail := func(status int, code string) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `<Error><Code>`+code+`</Code></Error>`)
	}
	key := strings.TrimPrefix(r.URL.Path, "/bucket/")
	switch {
	case m.broken:
		fail(http.StatusForbidden, "AccessDenied")
	case r.Method == http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		if source := r.Header.Get("X-Amz-Copy-Source"); source != "" {
			source, _ = url.PathUnescape(source)
			data, ok := m.objects[strings.TrimPrefix(source, "bucket/")]
			if !ok {
				fail(http.StatusNotFound, "NoSuchKey")
				return
			}
			body = []byte(data)
			defer io.WriteString(w, `<CopyObjectResult><ETag>x</ETag></CopyObjectResult>`) //nolint:errcheck
		}
		m.objects[key] = string(body)
	case r.Method == http.MethodDelete:
		delete(m.objects, key)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && r.URL.Query().Has("delete"):
		var batch struct{ Object []struct{ Key string } }
		_ = xml.NewDecoder(r.Body).Decode(&batch)
		for _, o := range batch.Object {
			delete(m.objects, o.Key)
		}
		_, _ = io.WriteString(w, `<DeleteResult/>`)
	case r.URL.Query().Has("prefix"):
		_, _ = io.WriteString(w, `<ListBucketResult>`)
		for _, k := range slices.Sorted(maps.Keys(m.objects)) {
			if strings.HasPrefix(k, r.URL.Query().Get("prefix")) {
				_, _ = io.WriteString(w, `<Contents><Key>`+k+`</Key></Contents>`)
			}
		}
		_, _ = io.WriteString(w, `</ListBucketResult>`)
	default:
		data, ok := m.objects[key]
		if !ok {
			fail(http.StatusNotFound, "NoSuchKey")
			return
		}
		_, _ = io.WriteString(w, data)
	}
}

// TestRecordTakedown: a takedown is about a record's path, and only the
// operator lifts it.
func TestRecordTakedown(t *testing.T) {
	eachAdminWorld(t, func(t *testing.T, w *signupWorld, did, token string) {
		const collection, rkey = "com.example.note", "one"
		uri := "at://" + did + "/" + collection + "/" + rkey
		write := func(method, text string) string {
			t.Helper()
			code, res := w.post(context.Background(), "com.atproto.repo."+method, token, map[string]any{
				"repo": did, "collection": collection, "rkey": rkey, "record": map[string]any{"$type": collection, "text": text},
			})
			if code != 200 {
				t.Fatalf("%s: %d %v", method, code, res)
			}
			cid, _ := res["cid"].(string)
			return cid
		}
		status := func(what, cid, takedown string) {
			t.Helper()
			code, body := w.admin("com.atproto.admin.getSubjectStatus?uri="+url.QueryEscape(uri), nil)
			w.expect(what, did, code, body, 200, `{"subject":{"$type":"com.atproto.repo.strongRef","uri":"at://DID/`+collection+`/`+rkey+`","cid":"`+cid+`"},"takedown":`+takedown+`}`)
		}
		missing := func(what string) {
			t.Helper()
			code, body := w.admin("com.atproto.admin.getSubjectStatus?uri="+url.QueryEscape(uri), nil)
			w.expect(what, did, code, body, 400, `{"error":"NotFound","message":"Subject not found"}`)
		}
		change := func(cid, takedown string) {
			t.Helper()
			body := `{"subject":{"$type":"com.atproto.repo.strongRef","uri":"` + uri + `","cid":"` + cid + `"},"takedown":` + takedown + `}`
			rec := w.adminPost("com.atproto.admin.updateSubjectStatus", body)
			if rec.Code != 200 || !sameBody(rec.Body.String(), body) {
				t.Fatalf("updateSubjectStatus: %d %s", rec.Code, rec.Body)
			}
		}

		add := func(rkey string) {
			t.Helper()
			if code, res := w.post(context.Background(), "com.atproto.repo.createRecord", token, map[string]any{
				"repo": did, "collection": collection, "rkey": rkey, "record": map[string]any{"$type": collection, "text": rkey},
			}); code != 200 {
				t.Fatalf("createRecord: %d %v", code, res)
			}
		}
		add("neighbour-1")
		add("three")
		// reads checks who gets to see the record.
		reads := func(what, cid, text string, shown bool) {
			t.Helper()
			query := "?repo=" + did + "&collection=" + collection
			found := `{"uri":"at://DID/` + collection + `/` + rkey + `","cid":"` + cid + `","value":{"$type":"` + collection + `","text":"` + text + `"}}`
			wantCode, want := 200, found
			if !shown {
				wantCode, want = 400, `{"error":"RecordNotFound","message":"Could not locate record: at://DID/`+collection+`/`+rkey+`"}`
			}
			for _, one := range []string{"&rkey=" + rkey, "&rkey=" + rkey + "&cid=" + cid} {
				for who, header := range map[string]map[string]string{"anyone": nil, "the owner": {"Authorization": "Bearer " + token}} {
					rec := serve(w.s, "GET", "/xrpc/com.atproto.repo.getRecord"+query+one, "", header)
					w.expect(what+", getRecord by "+who+one, did, rec.Code, rec.Body.String(), wantCode, want)
				}
				code, body := w.admin("com.atproto.repo.getRecord"+query+one, nil)
				w.expect(what+", getRecord by the operator"+one, did, code, body, 200, found)
			}
			// A page stays full without it, for the operator as well.
			rkeys := []string{"three", "one"}
			if !shown {
				rkeys[1] = "neighbour-1"
			}
			for who, header := range map[string]map[string]string{"anyone": nil, "the operator": {"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:"+w.s.config.AdminPassword))}} {
				rec := serve(w.s, "GET", "/xrpc/com.atproto.repo.listRecords"+query+"&limit=2", "", header)
				var page struct {
					Cursor  string
					Records []struct{ Uri string }
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
					t.Fatal(err)
				}
				var got []string
				for _, r := range page.Records {
					got = append(got, r.Uri[strings.LastIndex(r.Uri, "/")+1:])
				}
				if !slices.Equal(got, rkeys) || page.Cursor != rkeys[1] {
					t.Errorf("%s, listRecords by %s: %v, cursor %q, want %v", what, who, got, page.Cursor, rkeys)
				}
			}
			// The repo has it all the same.
			if rec := serve(w.s, "GET", "/xrpc/com.atproto.sync.getRecord?did="+did+"&collection="+collection+"&rkey="+rkey, "", nil); rec.Code != 200 || !bytes.Contains(rec.Body.Bytes(), []byte(text)) {
				t.Errorf("%s, sync.getRecord: %d, %d bytes", what, rec.Code, rec.Body.Len())
			}
		}

		const anyCid = "bafyreiclp443lavogvhj3d2ob2cxbfuscni2k5jk7bebjzg7khl3esabwq"
		missing("no record")
		change(anyCid, `{"applied":true}`) // nothing to hide, and nothing stays
		cid := write("createRecord", "hello")
		status("a new record", cid, `{"applied":false}`)
		change(anyCid, `{"applied":true,"ref":"case 1"}`)
		status("taken down", cid, `{"applied":true,"ref":"case 1"}`)
		change(cid, `{"applied":true,"ref":"case 2"}`)
		status("taken down again", cid, `{"applied":true,"ref":"case 2"}`)
		reads("taken down", cid, "hello", false)

		cid = write("putRecord", "changed")
		status("changed", cid, `{"applied":true,"ref":"case 2"}`)
		reads("changed", cid, "changed", false)
		write("deleteRecord", "")
		missing("deleted")
		cid = write("createRecord", "back")
		status("written again", cid, `{"applied":true,"ref":"case 2"}`)

		change(cid, `{"applied":false}`)
		status("restored", cid, `{"applied":false}`)
		reads("restored", cid, "back", true)
		change(cid, `{"applied":true}`)
		status("without a reference", cid, `{"applied":true,"ref":"T"}`)
	})
}

// TestRecordTakedownHidesALexicon: permission sets published here are read from
// the database, not through getRecord. A taken-down one can't be used.
func TestRecordTakedownHidesALexicon(t *testing.T) {
	eachAdminWorld(t, func(t *testing.T, w *signupWorld, did, token string) {
		ctx := context.Background()
		const collection, nsid = "com.atproto.lexicon.schema", "com.example.thing"
		code, res := w.post(ctx, "com.atproto.repo.createRecord", token, map[string]any{
			"repo": did, "collection": collection, "rkey": nsid, "validate": false,
			"record": map[string]any{"$type": collection, "lexicon": 1, "id": nsid, "defs": map[string]any{"main": map[string]any{"type": "token"}}},
		})
		if code != 200 {
			t.Fatalf("createRecord: %d %v", code, res)
		}
		for _, down := range []bool{false, true, false} {
			rec := w.adminPost("com.atproto.admin.updateSubjectStatus", fmt.Sprintf(
				`{"subject":{"$type":"com.atproto.repo.strongRef","uri":"at://%s/%s/%s","cid":"%s"},"takedown":{"applied":%t}}`, did, collection, nsid, res["cid"], down))
			if rec.Code != 200 {
				t.Fatalf("updateSubjectStatus: %d %s", rec.Code, rec.Body)
			}
			raw, hosted, err := w.s.readLocalLexicon(ctx, atmos.DID(did), nsid)
			if !hosted || (err != nil) != down || (len(raw) == 0) != down {
				t.Errorf("taken down: %t; read %d bytes, hosted %t, %v", down, len(raw), hosted, err)
			}
		}
	})
}

// TestSubjectStatusFaults: what an operator can't ask, in the reference's words.
func TestSubjectStatusFaults(t *testing.T) {
	w, did, _ := signedUp(t, signupDBs(t, "sqlite")())
	defer w.stopRelay()
	fault := func(message string) string { return `{"error":"InvalidRequest","message":"` + message + `"}` }
	const anyCid = "bafyreiclp443lavogvhj3d2ob2cxbfuscni2k5jk7bebjzg7khl3esabwq"
	for subject, want := range map[string]string{
		`{"$type":"com.example.other"}`: fault("Invalid subject (com.example.other)"),
		`{"$type":"com.atproto.repo.strongRef","uri":"at:space/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/com.example.space/self/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/com.example.note/a","cid":"` + anyCid + `"}`: fault("Space records cannot be taken down"),
	} {
		rec := w.adminPost("com.atproto.admin.updateSubjectStatus", `{"subject":`+subject+`,"takedown":{"applied":true}}`)
		w.expect(subject, did, rec.Code, rec.Body.String(), 400, want)
	}
	for query, want := range map[string]string{
		"":                                     fault("No provided subject"),
		"blob=" + anyCid:                       fault("Must provide a did to request blob state"),
		"did=" + did + "&blob=" + anyCid:       `{"error":"NotFound","message":"Subject not found"}`,
		"did=did:plc:aaaaaaaaaaaaaaaaaaaaaaaa": `{"error":"NotFound","message":"Subject not found"}`,
	} {
		code, body := w.admin("com.atproto.admin.getSubjectStatus?"+query, nil)
		w.expect(query, did, code, body, 400, want)
	}
}

// TestBlobTakedown: a taken-down blob can't be used again, and its file isn't
// where a public address points.
func TestBlobTakedown(t *testing.T) {
	eachAdminWorld(t, func(t *testing.T, w *signupWorld, did, token string) {
		ctx := context.Background()
		bucket := newMemoryS3(t, w.s)
		upload := func(data string) (map[string]any, cidutil.Key) {
			t.Helper()
			rec := serve(w.s, "POST", "/xrpc/com.atproto.repo.uploadBlob", data, map[string]string{"Authorization": "Bearer " + token, "Content-Type": "text/plain"})
			var res struct{ Blob map[string]any }
			if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || rec.Code != 200 {
				t.Fatalf("uploadBlob: %d %s", rec.Code, rec.Body)
			}
			c, err := cidutil.ParseKey(res.Blob["ref"].(map[string]any)["$link"].(string))
			if err != nil {
				t.Fatal(err)
			}
			return res.Blob, c
		}
		use := func(rkey string, blob map[string]any) (int, map[string]any) {
			return w.post(ctx, "com.atproto.repo.createRecord", token, map[string]any{
				"repo": did, "collection": "com.example.note", "rkey": rkey, "record": map[string]any{"$type": "com.example.note", "file": blob},
			})
		}
		blob, c := upload("a picture")
		if code, res := use("one", blob); code != 200 {
			t.Fatalf("createRecord: %d %v", code, res)
		}
		public := s3BlobKey(did, c)
		change := func(takedown string, want int) {
			t.Helper()
			rec := w.adminPost("com.atproto.admin.updateSubjectStatus", `{"subject":{"$type":"com.atproto.admin.defs#repoBlobRef","did":"`+did+`","cid":"`+c.String()+`"},"takedown":`+takedown+`}`)
			if rec.Code != want {
				t.Fatalf("updateSubjectStatus: %d %s, want %d", rec.Code, rec.Body, want)
			}
		}
		status := func(what, takedown string) {
			t.Helper()
			code, body := w.admin("com.atproto.admin.getSubjectStatus?did="+did+"&blob="+c.String(), nil)
			w.expect(what, did, code, body, 200, `{"subject":{"$type":"com.atproto.admin.defs#repoBlobRef","did":"DID","cid":"`+c.String()+`"},"takedown":`+takedown+`}`)
		}
		// inSpace writes a space record with the blob and one that stays up.
		another := cbor.ComputeCID(cbor.CodecRaw, []byte("another picture"))
		if err := w.s.db.Client().Create(&models.Blob{Did: did, Cid: another.Bytes(), CreatedAt: "now", Storage: "sqlite"}).Error; err != nil {
			t.Fatal(err)
		}
		inSpace := func() error {
			taken, _ := c.CID()
			return w.s.spaceStore(nil, did).claimBlobs([]spaceWrite{{Blobs: []lexdata.Blob{
				{Ref: lexdata.CIDLink(another)},
				{Ref: lexdata.CIDLink(taken), MimeType: "text/plain", Size: 9},
			}}})
		}
		get := func(what string, shown bool) {
			t.Helper()
			for who, header := range map[string]map[string]string{"anyone": nil, "the owner": {"Authorization": "Bearer " + token}} {
				rec := serve(w.s, "GET", "/xrpc/com.atproto.sync.getBlob?did="+did+"&cid="+c.String(), "", header)
				if shown && (rec.Code != 200 || rec.Body.String() != "a picture") {
					t.Errorf("%s, getBlob by %s: %d %s", what, who, rec.Code, rec.Body)
				} else if !shown {
					w.expect(what+", getBlob by "+who, did, rec.Code, rec.Body.String(), 400, `{"error":"InvalidRequest","message":"Blob not found"}`)
				}
			}
		}
		review := func(what string) {
			t.Helper()
			if code, body := w.admin("com.atproto.sync.getBlob?did="+did+"&cid="+c.String(), nil); code != 200 || body != "a picture" {
				t.Errorf("%s, getBlob by the operator: %d %s", what, code, body)
			}
		}
		get("a new blob", true)
		review("a new blob")
		hidden := func(what string) {
			t.Helper()
			if err := inSpace(); err == nil || err.Error() != "BlobNotFound: Could not find blob: "+c.String() {
				t.Errorf("%s: a space record with the blob: %v", what, err)
			}
			if _, _, found, err := w.s.readBlob(ctx, did, c); err != nil || found {
				t.Errorf("%s: the blob is readable (%v)", what, err)
			}
			const refused = `{"error":"InvalidRequest","message":"Blob has been takendown, cannot re-upload"}`
			rec := serve(w.s, "POST", "/xrpc/com.atproto.repo.uploadBlob", "a picture", map[string]string{"Authorization": "Bearer " + token, "Content-Type": "text/plain"})
			w.expect(what+", uploading it again", did, rec.Code, rec.Body.String(), 400, refused)
			get(what, false)
			if code, res := use("two", blob); code != 400 || res["error"] != "BlobNotFound" || res["message"] != "Could not find blob: "+c.String() {
				t.Errorf("%s: a new record with the blob: %d %v", what, code, res)
			}
		}

		status("a new blob", `{"applied":false}`)

		// S3 refuses. The blob is hidden all the same, and trying again ends it.
		bucket.broken = true
		change(`{"applied":true,"ref":"case 1"}`, 500)
		hidden("half taken down")
		bucket.broken = false
		change(`{"applied":true,"ref":"case 2"}`, 200)
		status("taken down", `{"applied":true,"ref":"case 2"}`)
		hidden("taken down")
		review("taken down")
		w.s.s3Config.CDNUrl = "https://cdn.test" // which doesn't have it
		review("taken down, with a public address")
		hidden("taken down, with a public address")
		w.s.s3Config.CDNUrl = ""
		if keys := bucket.keys(); len(keys) != 1 || !strings.HasPrefix(keys[0], "takendown/") || strings.Contains(keys[0], c.String()) {
			t.Errorf("taken down, the bucket has %v", keys)
		}
		change(`{"applied":true,"ref":"case 2"}`, 200)

		change(`{"applied":false}`, 200)
		status("restored", `{"applied":false}`)
		if keys := bucket.keys(); !slices.Equal(keys, []string{public}) {
			t.Errorf("restored, the bucket has %v", keys)
		}
		get("restored", true)
		if data, _, found, err := w.s.readBlob(ctx, did, c); err != nil || !found || string(data) != "a picture" {
			t.Errorf("restored, the blob is %q, %t, %v", data, found, err)
		}
		if code, res := use("two", blob); code != 200 {
			t.Errorf("a new record with the restored blob: %d %v", code, res)
		}
		if err := inSpace(); err != nil {
			t.Errorf("a space record with the restored blob: %v", err)
		}
		change(`{"applied":false}`, 200)

		// Deleting the account removes the hidden file too.
		change(`{"applied":true}`, 200)
		if code, body := w.admin("com.atproto.admin.deleteAccount", map[string]string{"did": did}); code != 200 {
			t.Fatalf("deleteAccount: %d %s", code, body)
		}
		if keys, n := bucket.keys(), w.count("takedowns", "true"); len(keys) != 0 || n != 0 {
			t.Errorf("after the account's deletion the bucket has %v, and %d takedowns are left", keys, n)
		}
	})
}

// TestBlobTakedownInTheDatabase: a blob that isn't on S3.
func TestBlobTakedownInTheDatabase(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		c := publishBlob(t, s, acct, "a picture", "text/plain")
		for _, down := range []bool{false, true, false} {
			if err := s.setBlobTakedown(t.Context(), acct.Did, cidutil.KeyOf(c), adminStatus{Applied: down}); err != nil {
				t.Fatal(err)
			}
			for _, method := range []string{"GET", "HEAD"} {
				want := 200
				if down {
					want = 400
				}
				target := "/xrpc/com.atproto.sync.getBlob?did=" + acct.Did + "&cid=" + c.String()
				if rec := serve(s, method, target, "", nil); rec.Code != want {
					t.Errorf("taken down: %t, %s: %d, want %d", down, method, rec.Code, want)
				}
				operator := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte("admin:"+s.config.AdminPassword))}
				if rec := serve(s, method, target, "", operator); rec.Code != 200 || (method == "GET" && rec.Body.String() != "a picture") {
					t.Errorf("taken down: %t, %s by the operator: %d %s", down, method, rec.Code, rec.Body)
				}
			}
		}
	})
}
