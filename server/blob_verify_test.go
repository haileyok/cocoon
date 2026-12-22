package server

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/metrics"
	"github.com/haileyok/cocoon/models"
	"github.com/ipfs/go-cid"
	"github.com/jcalabro/atmos/cbor"
	dto "github.com/prometheus/client_model/go"
)

// pngPayload starts as a PNG file does, so uploadBlob records image/png
// whatever type the client declares.
const pngPayload = "\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR13 test bytes\x00crc\x00\x00\x00\x00IDAT"

func imageRecord(c cbor.CID, mime string, size int64) MarshalableMap {
	blob := lexdata.Blob{Ref: lexdata.CIDLink(c), MimeType: mime, Size: size}
	return MarshalableMap{"$type": "app.bsky.feed.post", "text": "x", "embed": map[string]any{
		"$type": "app.bsky.embed.images", "images": []any{map[string]any{"image": blob, "alt": ""}},
	}}
}

// uploadAs uploads payload declaring contentType and returns the response.
func uploadAs(t *testing.T, s *Server, account *testAccount, payload, contentType string) ComAtprotoRepoUploadBlobResponse {
	t.Helper()
	c, w := newRequestContext("POST", "/xrpc/com.atproto.repo.uploadBlob", payload, map[string]string{"Content-Type": contentType})
	c.Set("repo", mustRepoActor(t, s, account.Did))
	if err := s.handleRepoUploadBlob(c); err != nil || w.Code != 200 {
		t.Fatalf("upload: %d %s %v", w.Code, w.Body.String(), err)
	}
	var resp ComAtprotoRepoUploadBlobResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

// postRecord writes through the HTTP route, so the response is the one
// clients see.
func writeBlobRecord(t *testing.T, s *Server, account *testAccount, endpoint, rkey string, record MarshalableMap) (int, map[string]string) {
	t.Helper()
	session, err := s.createSession(t.Context(), &mustRepoActor(t, s, account.Did).Repo)
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]any{"collection": "app.bsky.feed.post", "rkey": rkey, "record": record}
	if endpoint == "applyWrites" {
		body = map[string]any{"writes": []any{map[string]any{
			"$type": "com.atproto.repo.applyWrites#create", "collection": "app.bsky.feed.post", "rkey": rkey, "value": record,
		}}}
	}
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, repoSwapRequest(t, account.Did, session.AccessToken, endpoint, body))
	var out map[string]string
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out
}

func blobVerifyServer(t *testing.T) (*Server, *testAccount) {
	t.Helper()
	s, account := endpointTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	s.seedGenesisRepo(t, account.Did, account.SigningKey)
	return s, account
}

func recordCount(t *testing.T, s *Server, did string) int64 {
	t.Helper()
	var n int64
	if err := s.db.Client().Model(&models.Record{}).Where("did = ?", did).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRecordWriteRejectsUnknownBlob(t *testing.T) {
	for _, endpoint := range []string{"createRecord", "putRecord", "applyWrites"} {
		t.Run(endpoint, func(t *testing.T) {
			s, account := blobVerifyServer(t)
			other := s.createTestAccount(t, "other-uploader.pds.test")
			c := cbor.ComputeCID(cbor.CodecRaw, []byte(pngPayload))
			// Another account's upload of the same bytes does not count.
			uploadAs(t, s, other, pngPayload, "image/png")
			code, body := writeBlobRecord(t, s, account, endpoint, "one", imageRecord(c, "image/png", int64(len(pngPayload))))
			if code != 400 || body["error"] != "BlobNotFound" {
				t.Fatalf("unknown blob: %d %v", code, body)
			}
			if n := recordCount(t, s, account.Did); n != 0 {
				t.Fatalf("rejected write stored %d records", n)
			}
			if events := eventTypesFor(t, s, account.Did); len(events) != 0 {
				t.Fatalf("rejected write published %v", events)
			}
		})
	}
}

func TestRecordWriteChecksUntetheredBlobMetadata(t *testing.T) {
	s, account := blobVerifyServer(t)
	// The client's declared type is replaced by the sniffed one.
	resp := uploadAs(t, s, account, pngPayload, "image/jpeg")
	if resp.Blob.MimeType != "image/png" || resp.Blob.Size != len(pngPayload) {
		t.Fatalf("upload response: %+v", resp.Blob)
	}
	c, err := cbor.ParseCIDString(resp.Blob.Ref.Link)
	if err != nil {
		t.Fatal(err)
	}
	size := int64(len(pngPayload))
	for _, tc := range []struct {
		mime string
		size int64
		want string
	}{
		{"image/jpeg", size, "InvalidMimeType"},
		{"image/png", size + 1, "InvalidSize"},
	} {
		code, body := writeBlobRecord(t, s, account, "createRecord", "bad", imageRecord(c, tc.mime, tc.size))
		if code != 400 || body["error"] != tc.want {
			t.Fatalf("%s/%d: %d %v, want %s", tc.mime, tc.size, code, body, tc.want)
		}
	}
	if n := recordCount(t, s, account.Did); n != 0 {
		t.Fatalf("rejected writes stored %d records", n)
	}
	if code, body := writeBlobRecord(t, s, account, "createRecord", "good", imageRecord(c, "image/png", size)); code != 200 {
		t.Fatalf("matching reference: %d %v", code, body)
	}
	// As in the reference PDS, only the first reference is checked.
	if code, body := writeBlobRecord(t, s, account, "createRecord", "later", imageRecord(c, "image/webp", size)); code != 200 {
		t.Fatalf("reference to a permanent blob: %d %v", code, body)
	}
}

// A row written before uploads kept their type and size, in a table
// migrated from the old schema, still serves writes that name it.
func TestLegacyBlobRowStillUsable(t *testing.T) {
	s, account := blobVerifyServer(t)
	type legacyBlob struct {
		ID        uint
		CreatedAt string `gorm:"index"`
		Did       string `gorm:"index;index:idx_blob_did_cid"`
		Cid       []byte `gorm:"index;index:idx_blob_did_cid"`
		RefCount  int
		Storage   string `gorm:"default:sqlite"`
	}
	gdb := s.db.Client()
	if err := gdb.Migrator().DropTable("blobs"); err != nil {
		t.Fatal(err)
	}
	if err := gdb.Table("blobs").AutoMigrate(&legacyBlob{}); err != nil {
		t.Fatal(err)
	}
	if gdb.Migrator().HasColumn(&models.Blob{}, "mime_type") {
		t.Fatal("legacy schema already has mime_type")
	}
	c := cbor.ComputeCID(cbor.CodecRaw, []byte(pngPayload))
	old := legacyBlob{Did: account.Did, Cid: c.Bytes(), Storage: "sqlite"}
	if err := gdb.Table("blobs").Create(&old).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Create(&models.BlobPart{BlobID: old.ID, Data: []byte(pngPayload)}).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Whatever the record declares: nothing was recorded to compare with.
	if code, body := writeBlobRecord(t, s, account, "createRecord", "one", imageRecord(c, "image/jpeg", 1)); code != 200 {
		t.Fatalf("write naming a legacy blob: %d %v", code, body)
	}
	w := httptest.NewRecorder()
	s.echo.ServeHTTP(w, httptest.NewRequest("GET", "/xrpc/com.atproto.sync.getBlob?did="+account.Did+"&cid="+c.String(), nil))
	if w.Code != 200 || w.Body.String() != pngPayload {
		t.Fatalf("getBlob: %d %q", w.Code, w.Body.String())
	}
}

// A migrating account imports records naming blobs it has not uploaded yet,
// with the types its old PDS recorded. Neither the import nor later edits
// of those records are refused for that.
func TestImportUnaffectedByBlobVerification(t *testing.T) {
	s, account := blobVerifyServer(t)
	c := cbor.ComputeCID(cbor.CodecRaw, []byte(pngPayload))
	// The old PDS's sniffer named the type differently than ours does.
	imported := imageRecord(c, "image/apng", int64(len(pngPayload)))
	root, blocks, _ := importFixture(t, account.Did, []string{"app.bsky.feed.post/one"}, imported)
	if code, msg := callImportRepo(t, s, account, bytes.NewReader(importCAR(t, []cid.Cid{root}, blocks))); code != 200 {
		t.Fatalf("import naming a missing blob: %d %s", code, msg)
	}
	if resp := uploadAs(t, s, account, pngPayload, "image/png"); resp.Blob.MimeType != "image/png" {
		t.Fatalf("upload: %+v", resp.Blob)
	}
	// A new record naming the blob as the imported ones do is not checked
	// against our sniffer: the blob is permanent. (Before the edit below,
	// which would tether it anyway.)
	if code, body := writeBlobRecord(t, s, account, "createRecord", "two", imageRecord(c, "image/apng", int64(len(pngPayload)))); code != 200 {
		t.Fatalf("new record naming an imported blob: %d %v", code, body)
	}
	imported["text"] = "edited after migration"
	if code, body := writeBlobRecord(t, s, account, "putRecord", "one", imported); code != 200 {
		t.Fatalf("editing an imported record: %d %v", code, body)
	}
}

// The other order: the blob is uploaded first, then the import names it.
func TestUploadBeforeImportIsTethered(t *testing.T) {
	s, account := blobVerifyServer(t)
	c := cbor.ComputeCID(cbor.CodecRaw, []byte(pngPayload))
	if resp := uploadAs(t, s, account, pngPayload, "image/png"); resp.Blob.MimeType != "image/png" {
		t.Fatalf("upload: %+v", resp.Blob)
	}
	imported := imageRecord(c, "image/apng", int64(len(pngPayload)))
	root, blocks, _ := importFixture(t, account.Did, []string{"app.bsky.feed.post/one"}, imported)
	if code, msg := callImportRepo(t, s, account, bytes.NewReader(importCAR(t, []cid.Cid{root}, blocks))); code != 200 {
		t.Fatalf("import: %d %s", code, msg)
	}
	if code, body := writeBlobRecord(t, s, account, "createRecord", "two", imageRecord(c, "image/apng", int64(len(pngPayload)))); code != 200 {
		t.Fatalf("new record naming a blob uploaded before import: %d %v", code, body)
	}
}

// An upload that has to index the records first counts those that name it.
func TestUploadWithIncompleteBlobIndex(t *testing.T) {
	s, account := blobVerifyServer(t)
	c := cbor.ComputeCID(cbor.CodecRaw, []byte(pngPayload))
	root, blocks, _ := importFixture(t, account.Did, []string{"app.bsky.feed.post/one"}, imageRecord(c, "image/png", int64(len(pngPayload))))
	if code, msg := callImportRepo(t, s, account, bytes.NewReader(importCAR(t, []cid.Cid{root}, blocks))); code != 200 {
		t.Fatalf("import: %d %s", code, msg)
	}
	for _, table := range []string{"public_blob_refs", "public_blob_indices"} {
		if err := s.db.Exec(t.Context(), "DELETE FROM "+table, nil).Error; err != nil {
			t.Fatal(err)
		}
	}
	uploadAs(t, s, account, pngPayload, "image/png")
	var blob models.Blob
	if err := s.db.Client().Where("did = ?", account.Did).First(&blob).Error; err != nil || blob.RefCount != 1 || blob.Untethered {
		t.Fatalf("ref_count %d, untethered %t, %v; want 1 and false", blob.RefCount, blob.Untethered, err)
	}
}

func carriedOverMissingCount(t *testing.T) float64 {
	t.Helper()
	var m dto.Metric
	if err := metrics.BlobVerifyCarriedOverMissing.Write(&m); err != nil {
		t.Fatal(err)
	}
	return m.GetCounter().GetValue()
}

// Accounts can hold records naming blobs cocoon has no row for. Rewriting
// such a record unchanged must keep working; adding a new unknown blob, or
// naming the missing one from another record, must not.
func TestCarriedOverMissingBlobRef(t *testing.T) {
	s, account := blobVerifyServer(t)
	missing := cbor.ComputeCID(cbor.CodecRaw, []byte("never uploaded avatar"))
	profile := imageRecord(missing, "image/jpeg", 21)
	root, blocks, _ := importFixture(t, account.Did, []string{"app.bsky.feed.post/self"}, profile)
	if code, msg := callImportRepo(t, s, account, bytes.NewReader(importCAR(t, []cid.Cid{root}, blocks))); code != 200 {
		t.Fatalf("import: %d %s", code, msg)
	}
	before := carriedOverMissingCount(t)
	profile["text"] = "edited"
	if code, body := writeBlobRecord(t, s, account, "putRecord", "self", profile); code != 200 {
		t.Fatalf("carrying over a missing ref: %d %v", code, body)
	}
	if got := carriedOverMissingCount(t) - before; got != 1 {
		t.Fatalf("carried-over missing refs counted %v, want 1", got)
	}
	added := cbor.ComputeCID(cbor.CodecRaw, []byte("also never uploaded"))
	profile["banner"] = lexdata.Blob{Ref: lexdata.CIDLink(added), MimeType: "image/jpeg", Size: 19}
	if code, body := writeBlobRecord(t, s, account, "putRecord", "self", profile); code != 400 || body["error"] != "BlobNotFound" || !strings.Contains(body["message"], added.String()) {
		t.Fatalf("adding a new missing ref: %d %v", code, body)
	}
	if code, body := writeBlobRecord(t, s, account, "createRecord", "other", imageRecord(missing, "image/jpeg", 21)); code != 400 || body["error"] != "BlobNotFound" {
		t.Fatalf("naming the missing ref from another record: %d %v", code, body)
	}
}

func storedBlobMeta(t *testing.T, s *Server, did string, c cbor.CID) models.Blob {
	t.Helper()
	var blob models.Blob
	if err := s.db.Client().Where("did = ? AND cid = ?", did, c.Bytes()).First(&blob).Error; err != nil {
		t.Fatal(err)
	}
	if blob.MimeType == nil || blob.Size == nil {
		t.Fatal("blob has no metadata")
	}
	return blob
}

func TestReuploadKeepsFirstMetadata(t *testing.T) {
	const payload = "plain text blob"
	size := int64(len(payload))
	t.Run("untethered", func(t *testing.T) {
		s, account := blobVerifyServer(t)
		uploadAs(t, s, account, payload, "text/plain")
		resp := uploadAs(t, s, account, payload, "application/json")
		if resp.Blob.MimeType != "text/plain" {
			t.Fatalf("repeat upload answered %q, want the first type", resp.Blob.MimeType)
		}
		c := cbor.ComputeCID(cbor.CodecRaw, []byte(payload))
		if blob := storedBlobMeta(t, s, account.Did, c); *blob.MimeType != "text/plain" || !blob.Untethered {
			t.Fatalf("stored %q untethered=%v", *blob.MimeType, blob.Untethered)
		}
		if code, body := writeBlobRecord(t, s, account, "createRecord", "one", imageRecord(c, "application/json", size)); code != 400 || body["error"] != "InvalidMimeType" {
			t.Fatalf("second declared type: %d %v", code, body)
		}
		if code, body := writeBlobRecord(t, s, account, "createRecord", "one", imageRecord(c, resp.Blob.MimeType, size)); code != 200 {
			t.Fatalf("type from the repeat response: %d %v", code, body)
		}
	})
	t.Run("tethered", func(t *testing.T) {
		s, account := blobVerifyServer(t)
		uploadAs(t, s, account, payload, "text/plain")
		c := cbor.ComputeCID(cbor.CodecRaw, []byte(payload))
		if code, body := writeBlobRecord(t, s, account, "createRecord", "one", imageRecord(c, "text/plain", size)); code != 200 {
			t.Fatalf("first reference: %d %v", code, body)
		}
		// Any type will do for a record now, so the answer is the one declared.
		if resp := uploadAs(t, s, account, payload, "application/json"); resp.Blob.MimeType != "application/json" {
			t.Fatalf("repeat upload of a permanent blob answered %q", resp.Blob.MimeType)
		}
		if blob := storedBlobMeta(t, s, account.Did, c); *blob.MimeType != "text/plain" || *blob.Size != size || blob.Untethered {
			t.Fatalf("repeat upload changed a permanent blob: %q %d untethered=%v", *blob.MimeType, *blob.Size, blob.Untethered)
		}
	})
}

func blobRows(t *testing.T, s *Server, did string, c cbor.CID) (rows, parts int64) {
	t.Helper()
	if err := s.db.Client().Model(&models.Blob{}).Where("did = ? AND cid = ?", did, c.Bytes()).Count(&rows).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Client().Raw("SELECT COUNT(*) FROM blob_parts WHERE blob_id IN (SELECT id FROM blobs WHERE did = ? AND cid = ?)", did, c.Bytes()).Scan(&parts).Error; err != nil {
		t.Fatal(err)
	}
	return rows, parts
}

func TestRepeatedUploadStoresOnce(t *testing.T) {
	isolateAWSEnv(t)
	for _, storage := range []string{"sqlite", "s3"} {
		t.Run(storage, func(t *testing.T) {
			s, account := blobVerifyServer(t)
			payload := strings.Repeat("repeated upload ", blockSize/8)
			c := cbor.ComputeCID(cbor.CodecRaw, []byte(payload))
			key := s3BlobKey(account.Did, cidutil.KeyOf(c))
			var mu sync.Mutex
			puts := 0
			objects := map[string][]byte{}
			var deleted []string
			if storage == "s3" {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					defer mu.Unlock()
					k := strings.TrimPrefix(r.URL.Path, "/bucket/")
					switch {
					case r.Method == http.MethodPut:
						puts++
						objects[k], _ = io.ReadAll(r.Body)
					case r.Method == http.MethodGet:
						if b, ok := objects[k]; ok {
							_, _ = w.Write(b)
							return
						}
						w.WriteHeader(http.StatusNotFound)
					case r.Method == http.MethodPost && r.URL.Query().Has("delete"):
						var batch struct{ Object []struct{ Key string } }
						_ = xml.NewDecoder(r.Body).Decode(&batch)
						for _, o := range batch.Object {
							deleted = append(deleted, o.Key)
							delete(objects, o.Key)
						}
						_, _ = io.WriteString(w, `<DeleteResult/>`)
					default:
						t.Errorf("unexpected S3 request: %s %s", r.Method, r.URL)
						w.WriteHeader(400)
					}
				}))
				t.Cleanup(srv.Close)
				t.Cleanup(s.spaceJobs.wg.Wait)
				s.s3Config = &S3Config{BlobstoreEnabled: true, Endpoint: srv.URL, Bucket: "bucket", Region: "us-east-1", AccessKey: "k", SecretKey: "s"}
			}
			for range 3 {
				uploadAs(t, s, account, payload, "text/plain")
			}
			rows, parts := blobRows(t, s, account.Did, c)
			wantParts := int64(len(payload)+blockSize-1) / blockSize
			if storage == "s3" {
				wantParts = 0
				mu.Lock()
				if puts != 1 {
					t.Errorf("S3 PUTs = %d, want 1", puts)
				}
				mu.Unlock()
			}
			if rows != 1 || parts != wantParts {
				t.Fatalf("three uploads stored %d rows and %d parts, want 1 and %d", rows, parts, wantParts)
			}
			record := imageRecord(c, "text/plain", int64(len(payload)))
			mustApply(t, s, account.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("one"), Record: &record})
			e, w := newRequestContext("GET", fmt.Sprintf("/xrpc/com.atproto.sync.getBlob?did=%s&cid=%s", account.Did, c), "", nil)
			if err := s.handleSyncGetBlob(e); err != nil || w.Code != 200 || w.Body.String() != payload {
				t.Fatalf("getBlob: %d %v", w.Code, err)
			}
			// Removing the only reference frees the single copy.
			mustApply(t, s, account.Did, Op{Type: OpTypeDelete, Collection: "app.bsky.feed.post", Rkey: strPtr("one")})
			s.spaceJobs.wg.Wait()
			if rows, parts := blobRows(t, s, account.Did, c); rows != 0 || parts != 0 {
				t.Fatalf("garbage collection left %d rows and %d parts", rows, parts)
			}
			if storage == "s3" {
				mu.Lock()
				defer mu.Unlock()
				if len(deleted) != 1 || deleted[0] != key || len(objects) != 0 {
					t.Fatalf("S3 deletes = %v, remaining %d objects", deleted, len(objects))
				}
			}
		})
	}
}

func applyBatch(t *testing.T, s *Server, did string, ops ...Op) error {
	t.Helper()
	_, err := s.repoman.applyWrites(t.Context(), mustRepoActor(t, s, did).Repo, ops, nil, nil)
	return err
}

func wantBlobErr(t *testing.T, err error, name string) {
	t.Helper()
	var blobErr blobRefError
	if !errors.As(err, &blobErr) || blobErr.name != name {
		t.Fatalf("error = %v, want %s", err, name)
	}
}

// A path written twice in one batch: the second write's previous version is
// the first's, which is not committed and must not exempt anything.
func TestBatchVerifiesAgainstCommittedVersion(t *testing.T) {
	const payload = "batch blob"
	s, account := blobVerifyServer(t)
	uploadAs(t, s, account, payload, "text/plain")
	c := cbor.ComputeCID(cbor.CodecRaw, []byte(payload))
	good := imageRecord(c, "text/plain", int64(len(payload)))
	bad := imageRecord(c, "text/html", 999)
	err := applyBatch(t, s, account.Did,
		Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("a"), Record: &good},
		Op{Type: OpTypeUpdate, Collection: "app.bsky.feed.post", Rkey: strPtr("a"), Record: &bad})
	wantBlobErr(t, err, "InvalidMimeType")
	// The same mismatch on two paths, for comparison.
	err = applyBatch(t, s, account.Did,
		Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("a"), Record: &good},
		Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("b"), Record: &bad})
	wantBlobErr(t, err, "InvalidMimeType")
	if blob := storedBlobMeta(t, s, account.Did, c); !blob.Untethered || *blob.MimeType != "text/plain" {
		t.Fatalf("refused batches tethered the blob: %q untethered=%v", *blob.MimeType, blob.Untethered)
	}
}

// Every create and update in a batch has its blobs checked, as the
// reference's processWriteBlobs does, not only a path's last write: a later
// write that fixes the metadata, or deletes the record, does not excuse an
// earlier one.
func TestBatchVerifiesEveryWriteToAPath(t *testing.T) {
	const payload = "batch blob"
	c := cbor.ComputeCID(cbor.CodecRaw, []byte(payload))
	t.Run("create then corrected update", func(t *testing.T) {
		s, account := blobVerifyServer(t)
		uploadAs(t, s, account, payload, "text/plain")
		bad := imageRecord(c, "text/html", 999)
		good := imageRecord(c, "text/plain", int64(len(payload)))
		err := applyBatch(t, s, account.Did,
			Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("a"), Record: &bad},
			Op{Type: OpTypeUpdate, Collection: "app.bsky.feed.post", Rkey: strPtr("a"), Record: &good})
		wantBlobErr(t, err, "InvalidMimeType")
		if blob := storedBlobMeta(t, s, account.Did, c); !blob.Untethered {
			t.Fatal("refused batch tethered the blob")
		}
	})
	t.Run("create then delete", func(t *testing.T) {
		s, account := blobVerifyServer(t)
		unknown := imageRecord(cbor.ComputeCID(cbor.CodecRaw, []byte("never uploaded")), "image/jpeg", 14)
		err := applyBatch(t, s, account.Did,
			Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("b"), Record: &unknown},
			Op{Type: OpTypeDelete, Collection: "app.bsky.feed.post", Rkey: strPtr("b")})
		wantBlobErr(t, err, "BlobNotFound")
	})
}

func TestCarriedOverMissingCountedAfterCommit(t *testing.T) {
	s, account := blobVerifyServer(t)
	missing := cbor.ComputeCID(cbor.CodecRaw, []byte("never uploaded avatar"))
	profile := imageRecord(missing, "image/jpeg", 21)
	root, blocks, _ := importFixture(t, account.Did, []string{"app.bsky.feed.post/self"}, profile)
	if code, msg := callImportRepo(t, s, account, bytes.NewReader(importCAR(t, []cid.Cid{root}, blocks))); code != 200 {
		t.Fatalf("import: %d %s", code, msg)
	}
	profile["text"] = "edited"
	carry := Op{Type: OpTypeUpdate, Collection: "app.bsky.feed.post", Rkey: strPtr("self"), Record: &profile}
	before := carriedOverMissingCount(t)

	// A later write in the batch fails verification.
	other := imageRecord(cbor.ComputeCID(cbor.CodecRaw, []byte("also missing")), "image/jpeg", 12)
	err := applyBatch(t, s, account.Did, carry, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("x"), Record: &other})
	wantBlobErr(t, err, "BlobNotFound")
	if got := carriedOverMissingCount(t) - before; got != 0 {
		t.Fatalf("refused batch counted %v", got)
	}

	// Indexing succeeds, but the enclosing transaction fails to publish.
	if err := s.db.Client().Exec(`CREATE TRIGGER fail_event BEFORE INSERT ON event_records BEGIN SELECT RAISE(ABORT, 'test failure'); END`).Error; err != nil {
		t.Fatal(err)
	}
	if err := applyBatch(t, s, account.Did, carry); err == nil {
		t.Fatal("expected event failure")
	}
	if got := carriedOverMissingCount(t) - before; got != 0 {
		t.Fatalf("rolled-back write counted %v", got)
	}
	if err := s.db.Client().Exec("DROP TRIGGER fail_event").Error; err != nil {
		t.Fatal(err)
	}
	if err := applyBatch(t, s, account.Did, carry); err != nil {
		t.Fatal(err)
	}
	if got := carriedOverMissingCount(t) - before; got != 1 {
		t.Fatalf("committed write counted %v, want 1", got)
	}
}

func TestCarriedOverStoredBlobNotCounted(t *testing.T) {
	const payload = "stored avatar"
	s, account := blobVerifyServer(t)
	uploadAs(t, s, account, payload, "text/plain")
	c := cbor.ComputeCID(cbor.CodecRaw, []byte(payload))
	profile := imageRecord(c, "text/plain", int64(len(payload)))
	mustApply(t, s, account.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("self"), Record: &profile})
	before := carriedOverMissingCount(t)
	profile["text"] = "edited"
	mustApply(t, s, account.Did, Op{Type: OpTypeUpdate, Collection: "app.bsky.feed.post", Rkey: strPtr("self"), Record: &profile})
	if got := carriedOverMissingCount(t) - before; got != 0 {
		t.Fatalf("carrying over a stored blob counted %v", got)
	}
}

// A first upload the server could not type stays open to a better type
// until a record names it.
func TestReuploadUpgradesOctetStream(t *testing.T) {
	const payload = "\x00\x01\x02\x03 unsniffable image bytes"
	size := int64(len(payload))
	c := cbor.ComputeCID(cbor.CodecRaw, []byte(payload))
	t.Run("untethered", func(t *testing.T) {
		s, account := blobVerifyServer(t)
		if resp := uploadAs(t, s, account, payload, "application/octet-stream"); resp.Blob.MimeType != "application/octet-stream" {
			t.Fatalf("first upload: %q", resp.Blob.MimeType)
		}
		if resp := uploadAs(t, s, account, payload, "image/heic"); resp.Blob.MimeType != "image/heic" {
			t.Fatalf("repeat upload answered %q, want image/heic", resp.Blob.MimeType)
		}
		// A generic type never replaces a specific one.
		if resp := uploadAs(t, s, account, payload, "application/octet-stream"); resp.Blob.MimeType != "image/heic" {
			t.Fatalf("generic repeat answered %q", resp.Blob.MimeType)
		}
		if code, body := writeBlobRecord(t, s, account, "createRecord", "one", imageRecord(c, "image/heic", size)); code != 200 {
			t.Fatalf("upgraded type: %d %v", code, body)
		}
	})
	t.Run("tethered", func(t *testing.T) {
		s, account := blobVerifyServer(t)
		uploadAs(t, s, account, payload, "application/octet-stream")
		if code, body := writeBlobRecord(t, s, account, "createRecord", "one", imageRecord(c, "application/octet-stream", size)); code != 200 {
			t.Fatalf("first reference: %d %v", code, body)
		}
		if resp := uploadAs(t, s, account, payload, "image/heic"); resp.Blob.MimeType != "image/heic" {
			t.Fatalf("repeat upload of a permanent blob answered %q", resp.Blob.MimeType)
		}
		if blob := storedBlobMeta(t, s, account.Did, c); *blob.MimeType != "application/octet-stream" {
			t.Fatalf("permanent blob changed to %q", *blob.MimeType)
		}
	})
}

// Tethering is per account: another account's upload of the same bytes
// keeps its own first-reference check.
func TestTetherOnlyWritingAccount(t *testing.T) {
	const payload = "shared bytes"
	s, account := blobVerifyServer(t)
	other := s.createTestAccount(t, "other-tether.pds.test")
	s.seedGenesisRepo(t, other.Did, other.SigningKey)
	uploadAs(t, s, account, payload, "text/plain")
	uploadAs(t, s, other, payload, "text/plain")
	c := cbor.ComputeCID(cbor.CodecRaw, []byte(payload))
	size := int64(len(payload))
	if code, body := writeBlobRecord(t, s, account, "createRecord", "one", imageRecord(c, "text/plain", size)); code != 200 {
		t.Fatalf("first reference: %d %v", code, body)
	}
	if blob := storedBlobMeta(t, s, other.Did, c); !blob.Untethered {
		t.Fatal("another account's write tethered this account's blob")
	}
	if code, body := writeBlobRecord(t, s, other, "createRecord", "one", imageRecord(c, "text/html", size)); code != 400 || body["error"] != "InvalidMimeType" {
		t.Fatalf("other account's first reference: %d %v", code, body)
	}
}

// A batch that writes one path more than once commits one record, so its
// carried-over missing refs are counted once: by the path's last write, and
// once per blob however often that record names it. A path the batch ends by
// deleting commits no record and counts nothing.
func TestCarriedOverMissingCountedOncePerPath(t *testing.T) {
	s, account := blobVerifyServer(t)
	missing := cbor.ComputeCID(cbor.CodecRaw, []byte("never uploaded avatar"))
	root, blocks, _ := importFixture(t, account.Did, []string{"app.bsky.feed.post/self"}, imageRecord(missing, "image/jpeg", 21))
	if code, msg := callImportRepo(t, s, account, bytes.NewReader(importCAR(t, []cid.Cid{root}, blocks))); code != 200 {
		t.Fatalf("import: %d %s", code, msg)
	}
	version := func(text string) *MarshalableMap {
		r := imageRecord(missing, "image/jpeg", 21)
		r["text"] = text
		return &r
	}
	update := func(r *MarshalableMap) Op {
		return Op{Type: OpTypeUpdate, Collection: "app.bsky.feed.post", Rkey: strPtr("self"), Record: r}
	}
	counted := func(t *testing.T, ops ...Op) float64 {
		t.Helper()
		before := carriedOverMissingCount(t)
		if err := applyBatch(t, s, account.Did, ops...); err != nil {
			t.Fatal(err)
		}
		return carriedOverMissingCount(t) - before
	}

	if got := counted(t, update(version("first")), update(version("second"))); got != 1 {
		t.Fatalf("path updated twice in one batch counted %v, want 1", got)
	}
	twice := version("the same blob twice")
	images := (*twice)["embed"].(map[string]any)["images"].([]any)
	(*twice)["embed"].(map[string]any)["images"] = append(images, images[0])
	if got := counted(t, update(twice)); got != 1 {
		t.Fatalf("record naming the missing blob twice counted %v, want 1", got)
	}
	if got := counted(t, update(version("then deleted")), Op{Type: OpTypeDelete, Collection: "app.bsky.feed.post", Rkey: strPtr("self")}); got != 0 {
		t.Fatalf("path updated then deleted in one batch counted %v, want 0", got)
	}
}

// The declared type is read as the reference's xrpc-server reads
// Content-Type (normalizeMime): without parameters. So parameters never reach
// the stored type, and application/octet-stream with parameters or in another
// case is still the generic type: it neither replaces a generic first type
// nor stops a specific one from replacing it.
func TestUploadDeclaredTypeDropsParameters(t *testing.T) {
	const payload = "\x00\x01\x02\x03 unsniffable bytes, declared types"
	t.Run("parameters", func(t *testing.T) {
		s, account := blobVerifyServer(t)
		if resp := uploadAs(t, s, account, payload, "image/heic; foo=bar"); resp.Blob.MimeType != "image/heic" {
			t.Fatalf("upload answered %q, want image/heic", resp.Blob.MimeType)
		}
	})
	for _, generic := range []string{"application/octet-stream; charset=binary", "Application/Octet-Stream"} {
		t.Run(generic, func(t *testing.T) {
			s, account := blobVerifyServer(t)
			uploadAs(t, s, account, payload, "application/octet-stream")
			if resp := uploadAs(t, s, account, payload, generic); resp.Blob.MimeType != "application/octet-stream" {
				t.Fatalf("generic repeat answered %q", resp.Blob.MimeType)
			}
			if resp := uploadAs(t, s, account, payload, "image/heic"); resp.Blob.MimeType != "image/heic" {
				t.Fatalf("specific repeat answered %q, want image/heic", resp.Blob.MimeType)
			}
		})
	}
	t.Run("generic first upload in another case", func(t *testing.T) {
		s, account := blobVerifyServer(t)
		uploadAs(t, s, account, payload, "Application/Octet-Stream")
		if resp := uploadAs(t, s, account, payload, "image/heic"); resp.Blob.MimeType != "image/heic" {
			t.Fatalf("specific repeat answered %q, want image/heic", resp.Blob.MimeType)
		}
	})
}
