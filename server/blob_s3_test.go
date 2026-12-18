package server

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/models"
)

// fakeS3 is a minimal path-style S3 endpoint serving GetObject and
// ListObjectsV2 over an in-memory bucket.
func fakeS3(t *testing.T, bucket string, objects map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/")
		if path == bucket {
			prefix := r.URL.Query().Get("prefix")
			var keys []string
			for k := range objects {
				if strings.HasPrefix(k, prefix) {
					keys = append(keys, k)
				}
			}
			sort.Strings(keys)
			type content struct {
				Key  string
				Size int
			}
			type result struct {
				XMLName  xml.Name `xml:"ListBucketResult"`
				Name     string
				Prefix   string
				KeyCount int
				MaxKeys  int
				Contents []content
			}
			res := result{Name: bucket, Prefix: prefix, KeyCount: len(keys), MaxKeys: 1000}
			for _, k := range keys {
				res.Contents = append(res.Contents, content{Key: k, Size: len(objects[k])})
			}
			w.Header().Set("Content-Type", "application/xml")
			_ = xml.NewEncoder(w).Encode(res)
			return
		}
		key, ok := strings.CutPrefix(path, bucket+"/")
		body, found := objects[key]
		if !ok || !found {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `<Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message></Error>`)
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Check the actual DeleteObjects requests since the last check, including
// duplicate keys and any unexpected requests for another account's files.
func recordS3Deletes(t *testing.T, s *Server) func(...string) {
	t.Helper()
	isolateAWSEnv(t)
	var mu sync.Mutex
	var keys []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			_, _ = io.Copy(io.Discard, r.Body)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/bucket" || !r.URL.Query().Has("delete") {
			t.Errorf("unexpected S3 request: %s %s", r.Method, r.URL)
			w.WriteHeader(400)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("reading delete body: %v", err)
			w.WriteHeader(400)
			return
		}
		sum := md5.Sum(body)
		wantMD5 := base64.StdEncoding.EncodeToString(sum[:])
		if gotMD5 := r.Header.Get("Content-Md5"); gotMD5 != wantMD5 {
			t.Errorf("DeleteObjects Content-MD5 = %q, want %q", gotMD5, wantMD5)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `<Error><Code>MissingContentMD5</Code></Error>`)
			return
		}
		for _, hdr := range []string{"X-Amz-Checksum-Crc32", "X-Amz-Sdk-Checksum-Algorithm"} {
			if v := r.Header.Get(hdr); v != "" {
				t.Errorf("DeleteObjects unexpected header %s = %q", hdr, v)
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `<Error><Code>InvalidRequest</Code></Error>`)
				return
			}
		}
		var batch struct{ Object []struct{ Key string } }
		if err := xml.NewDecoder(bytes.NewReader(body)).Decode(&batch); err != nil || len(batch.Object) == 0 || len(batch.Object) > 500 {
			t.Errorf("invalid delete batch: %d objects, %v", len(batch.Object), err)
		}
		mu.Lock()
		for _, obj := range batch.Object {
			keys = append(keys, obj.Key)
		}
		mu.Unlock()
		_, _ = io.WriteString(w, `<DeleteResult/>`)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(s.spaceJobs.wg.Wait)
	s.s3Config = &S3Config{BlobstoreEnabled: true, Endpoint: srv.URL, Bucket: "bucket", Region: "us-east-1", AccessKey: "k", SecretKey: "s"}
	return func(want ...string) {
		t.Helper()
		s.spaceJobs.wg.Wait()
		mu.Lock()
		defer mu.Unlock()
		slices.Sort(keys)
		slices.Sort(want)
		if !slices.Equal(keys, want) {
			t.Fatalf("S3 deletes = %v, want %v", keys, want)
		}
		keys = nil
	}
}

func TestS3CleanupPublicWrites(t *testing.T) {
	s := newTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	account := s.createTestAccount(t, "cleanup.test")
	s.seedGenesisRepo(t, account.Did, account.SigningKey)
	check := recordS3Deletes(t, s)
	c, rec := blobRecord(t, "photo")
	uploadTestBlob(t, s, account, "photo")
	uploadTestBlob(t, s, account, "photo")
	create := Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("one"), Record: &rec}
	remove := Op{Type: OpTypeDelete, Collection: create.Collection, Rkey: create.Rkey}
	// A transient link keeps the upload available for later use, but private.
	mustApply(t, s, account.Did, create, remove)
	check()
	assertBlobRefs(t, s, account.Did, c, 0)
	assertListedBlobs(t, s, account.Did)

	mustApply(t, s, account.Did, create)
	create.Rkey = strPtr("two")
	mustApply(t, s, account.Did, remove, create)
	check()

	// Indexing succeeds, but the enclosing transaction fails to publish.
	if err := s.db.Client().Exec(`CREATE TRIGGER fail_event BEFORE INSERT ON event_records BEGIN SELECT RAISE(ABORT, 'test failure'); END`).Error; err != nil {
		t.Fatal(err)
	}
	remove.Rkey = create.Rkey
	if _, err := s.repoman.applyWrites(t.Context(), mustRepoActor(t, s, account.Did).Repo, []Op{remove}, nil, nil); err == nil {
		t.Fatal("expected event failure")
	}
	check()
	assertBlobRefs(t, s, account.Did, c, 1)
	if err := s.db.Client().Exec("DROP TRIGGER fail_event").Error; err != nil {
		t.Fatal(err)
	}
	mustApply(t, s, account.Did, remove)
	check("blobs/" + account.Did + "/" + c.String())
	uploadTestBlob(t, s, account, "photo")
	mustApply(t, s, account.Did, create)
	assertBlobRefs(t, s, account.Did, c, 1)
	check()
}

func TestS3CleanupSharedSpaceBlob(t *testing.T) {
	p := newSpaceNet(t).newPDS()
	alice := p.createActor("alice")
	check := recordS3Deletes(t, p.s)
	sp := createSpace(t, alice, spaceOpts{})
	blob, c := spaceBlobsUpload(t, alice, []byte("shared"))
	create := recordsCreateWrite("photo", "shared")
	create["value"] = spaceBlobsRecord("shared", blob)
	remove := map[string]any{"$type": "com.atproto.space.applyWrites#delete", "collection": testCollection, "rkey": "photo"}
	mustOK(t, alice.post("com.atproto.space.applyWrites", map[string]any{
		"repo": alice.did, "space": sp, "writes": []any{create, remove},
	}))
	check()
	expectErr(t, spaceBlobsPublicGet(alice, c), 400, "BlobNotFound")

	mustOK(t, doWrite(alice, sp, writeOpts{rkey: "photo", record: spaceBlobsRecord("shared", blob)}))
	mustOK(t, alice.post("com.atproto.repo.createRecord", map[string]any{
		"repo": alice.did, "collection": "app.bsky.actor.profile", "rkey": "self",
		"record": map[string]any{"$type": "app.bsky.actor.profile", "avatar": blob},
	}))
	mustOK(t, alice.post("com.atproto.repo.deleteRecord", map[string]any{
		"repo": alice.did, "collection": "app.bsky.actor.profile", "rkey": "self",
	}))
	check()
	mustOK(t, doDel(alice, sp, "", "photo"))
	check("blobs/" + alice.did + "/" + c)

	// A positive legacy count can keep one of several rows for the same key.
	blob, c = spaceBlobsUpload(t, alice, []byte("duplicate"))
	mustOK(t, doWrite(alice, sp, writeOpts{rkey: "next", record: spaceBlobsRecord("next", blob)}))
	if err := p.s.db.Client().Exec("UPDATE blobs SET ref_count = 1 WHERE did = ?", alice.did).Error; err != nil {
		t.Fatal(err)
	}
	spaceBlobsUpload(t, alice, []byte("duplicate"))
	mustOK(t, clearRecords(alice, sp))
	check()
	assertBlobRefs(t, p.s, alice.did, mustCid(t, c), 1)
}

func TestS3CleanupClearRecords(t *testing.T) {
	p := newSpaceNet(t).newPDS()
	alice := p.createActor("alice")
	check := recordS3Deletes(t, p.s)
	sp := createSpace(t, alice, spaceOpts{})
	var want []string
	for _, name := range []string{"first", "unknown", "last"} {
		blob, c := spaceBlobsUpload(t, alice, []byte(name))
		mustOK(t, doWrite(alice, sp, writeOpts{rkey: name, record: spaceBlobsRecord(name, blob)}))
		if name == "unknown" {
			// A missing storage value must neither abort the write nor imply S3.
			if err := p.s.db.Client().Exec("UPDATE blobs SET storage = NULL WHERE did = ? AND cid = ?", alice.did, mustCid(t, c).Bytes()).Error; err != nil {
				t.Fatal(err)
			}
		} else {
			want = append(want, "blobs/"+alice.did+"/"+c)
		}
	}
	mustOK(t, clearRecords(alice, sp))
	check(want...)
}

func TestS3CleanupSpaceImportRollback(t *testing.T) {
	p := newSpaceNet(t).newPDS()
	alice := p.createActor("alice")
	check := recordS3Deletes(t, p.s)
	sp := createSpace(t, alice, spaceOpts{policy: memberPolicy(map[string]any{"publishPolicy": true})})
	archive := migrationGetRepo(t, alice, sp)
	blob, c := spaceBlobsUpload(t, alice, []byte("photo"))
	mustOK(t, doWrite(alice, sp, writeOpts{rkey: "photo", record: spaceBlobsRecord("photo", blob)}))

	// Rebuilding the authority's published policy follows removal of the photo.
	db := p.s.db.Client()
	if err := db.Exec(`CREATE TRIGGER fail_policy BEFORE INSERT ON space_records BEGIN SELECT RAISE(ABORT, 'test failure'); END`).Error; err != nil {
		t.Fatal(err)
	}
	if res := migrationImportRepo(t, alice, archive); res.status != http.StatusInternalServerError {
		t.Fatalf("expected policy failure, got %d %s", res.status, res.raw)
	}
	check()
	assertBlobRefs(t, p.s, alice.did, mustCid(t, c), 0)
	if err := db.Exec("DROP TRIGGER fail_policy").Error; err != nil {
		t.Fatal(err)
	}
	mustOK(t, migrationImportRepo(t, alice, archive))
	check("blobs/" + alice.did + "/" + c)
}

func TestS3CleanupDeleteAccount(t *testing.T) {
	s := newTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	a := s.createTestAccount(t, "cleanup.test")
	other := s.createTestAccount(t, "other.test")
	uploadTestBlob(t, s, a, "local")
	uploadTestBlob(t, s, other, "keep")
	check := recordS3Deletes(t, s)
	uploadTestBlob(t, s, other, "photo")
	uploadTestBlob(t, s, a, "photo")
	uploadTestBlob(t, s, a, "photo")
	c, _ := blobRecord(t, "photo")
	// The last statement fails after the account's files have been collected.
	if err := s.db.Client().Exec(`CREATE TRIGGER fail_account BEFORE DELETE ON repos BEGIN SELECT RAISE(ABORT, 'test failure'); END`).Error; err != nil {
		t.Fatal(err)
	}
	deleteTestAccount(t, s, a, http.StatusInternalServerError)
	check()
	assertBlobRefs(t, s, a.Did, c, 0)
	if err := s.db.Client().Exec("DROP TRIGGER fail_account").Error; err != nil {
		t.Fatal(err)
	}
	deleteTestAccount(t, s, a, http.StatusOK)
	check("blobs/" + a.Did + "/" + c.String())
	assertBlobRefs(t, s, other.Did, c, 0)
	var parts []models.BlobPart
	if err := s.db.Client().Find(&parts).Error; err != nil {
		t.Fatal(err)
	}
	if len(parts) != 1 || string(parts[0].Data) != "keep" {
		t.Fatal("only the other account's local file should remain")
	}
}

func deleteTestAccount(t *testing.T, s *Server, a *testAccount, want int) {
	t.Helper()
	if err := s.db.Client().Model(&models.Repo{}).Where("did = ?", a.Did).Updates(map[string]any{
		"account_delete_code": "CONFIRM", "account_delete_code_expires_at": time.Now().Add(time.Hour),
	}).Error; err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(ComAtprotoServerDeleteAccountRequest{Did: a.Did, Password: a.Password, Token: "CONFIRM"})
	if err != nil {
		t.Fatal(err)
	}
	e, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.deleteAccount", string(body), nil)
	if err := s.handleServerDeleteAccount(e); err != nil || w.Code != want {
		t.Fatalf("delete account: %d %s %v, want %d", w.Code, w.Body.String(), err, want)
	}
}

func isolateAWSEnv(t *testing.T) {
	t.Helper()
	emptyDir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(emptyDir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(emptyDir, "credentials"))
	for _, k := range []string{
		"AWS_PROFILE",
		"AWS_REGION",
		"AWS_DEFAULT_REGION",
		"AWS_CA_BUNDLE",
		"AWS_ENDPOINT_URL",
		"AWS_ENDPOINT_URL_S3",
		"AWS_USE_FIPS_ENDPOINT",
		"AWS_USE_DUALSTACK_ENDPOINT",
		"AWS_MAX_ATTEMPTS",
		"AWS_RETRY_MODE",
		"AWS_DEFAULTS_MODE",
	} {
		t.Setenv(k, "")
	}
}

func newTimedS3Server(t *testing.T) *Server {
	t.Helper()
	isolateAWSEnv(t)
	s := newTestServer(t)
	s.s3Config = &S3Config{BlobstoreEnabled: true, Endpoint: "http://localhost:1", Bucket: "bucket", Region: "test", AccessKey: "k", SecretKey: "s"}
	previous := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = previous })
	return s
}

func TestS3CleanupDeleteAccountAfterBatchTimeout(t *testing.T) {
	s := newTimedS3Server(t)
	s.evtman = s.newTestEvtman(t)
	a := s.createTestAccount(t, "slow.test")
	var files []models.Blob
	for i := range 501 {
		c, _ := blobRecord(t, fmt.Sprint(i))
		files = append(files, models.Blob{Did: a.Did, Cid: c.Bytes(), Storage: "s3"})
	}
	if err := s.db.Client().CreateInBatches(files, 100).Error; err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		var sizes []int
		http.DefaultTransport = backupTransport(func(r *http.Request) (*http.Response, error) {
			defer r.Body.Close()
			var batch struct{ Object []struct{ Key string } }
			if err := xml.NewDecoder(r.Body).Decode(&batch); err != nil {
				t.Fatal(err)
			}
			sizes = append(sizes, len(batch.Object))
			if len(sizes) == 1 {
				<-r.Context().Done()
				return nil, r.Context().Err()
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
		})
		start := time.Now()
		deleteTestAccount(t, s, a, http.StatusOK)
		if took := time.Since(start); took != deletionAnswerWait {
			t.Errorf("answered after %v although S3 hangs, want %v", took, deletionAnswerWait)
		}
		time.Sleep(time.Hour) // the rest goes on without the client
		synctest.Wait()
		if !slices.Equal(sizes, []int{500, 1}) {
			t.Fatalf("delete batches after timeout = %v, want [500 1]", sizes)
		}
	})
}

func TestS3CleanupShutdown(t *testing.T) {
	s := newTimedS3Server(t)
	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{}, 7)
		http.DefaultTransport = backupTransport(func(r *http.Request) (*http.Response, error) {
			defer r.Body.Close()
			started <- struct{}{}
			<-r.Context().Done()
			return nil, r.Context().Err()
		})
		for i := range 6 {
			c, _ := blobRecord(t, fmt.Sprint(i))
			s.queueS3Deletes(testDid, []cidutil.Key{cidutil.KeyOf(c)})
		}
		synctest.Wait()
		if len(started) != 5 {
			t.Fatalf("started %d requests, want five running and one waiting", len(started))
		}
		start := time.Now()
		s.drainSpaceJobs()
		if elapsed := time.Since(start); elapsed != spaceJobsGrace {
			t.Fatalf("shutdown took %s, want %s", elapsed, spaceJobsGrace)
		}
		c, _ := blobRecord(t, "after shutdown")
		s.queueS3Deletes(testDid, []cidutil.Key{cidutil.KeyOf(c)})
		synctest.Wait()
		if len(started) != 5 {
			t.Fatal("cleanup started another request during or after shutdown")
		}
	})
}

func TestS3CleanupQueueWaitDoesNotConsumeTimeout(t *testing.T) {
	s := newTimedS3Server(t)
	synctest.Test(t, func(t *testing.T) {
		// Five requests occupy the slots for 20 seconds. The sixth needs
		// another 20 seconds, longer in total than one request's deadline.
		start := time.Now()
		completed := make(chan struct{}, 6)
		http.DefaultTransport = backupTransport(func(r *http.Request) (*http.Response, error) {
			defer r.Body.Close()
			select {
			case <-r.Context().Done():
				return nil, r.Context().Err()
			case <-time.After(20 * time.Second):
				completed <- struct{}{}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
			}
		})
		for i := range 6 {
			c, _ := blobRecord(t, fmt.Sprint(i))
			s.queueS3Deletes(testDid, []cidutil.Key{cidutil.KeyOf(c)})
		}
		s.spaceJobs.wg.Wait()
		if elapsed := time.Since(start); len(completed) != 6 || elapsed != 40*time.Second {
			t.Fatalf("completed %d deletes in %s, want 6 in 40s", len(completed), elapsed)
		}
	})
}

func TestS3CleanupContinuesAfterBatchFailure(t *testing.T) {
	isolateAWSEnv(t)
	s := newTestServer(t)
	var logs bytes.Buffer
	s.logger = slog.New(slog.NewTextHandler(&logs, nil))
	var mu sync.Mutex
	var sizes []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var batch struct{ Object []struct{ Key string } }
		if err := xml.NewDecoder(r.Body).Decode(&batch); err != nil {
			t.Error(err)
		}
		mu.Lock()
		defer mu.Unlock()
		sizes = append(sizes, len(batch.Object))
		if len(sizes) == 1 {
			w.WriteHeader(403)
			_, _ = io.WriteString(w, `<Error><Code>AccessDenied</Code></Error>`)
			return
		}
		_, _ = io.WriteString(w, `<DeleteResult><Error><Key>failed</Key><Code>InvalidRequest</Code></Error></DeleteResult>`)
	}))
	defer srv.Close()
	s.s3Config = &S3Config{BlobstoreEnabled: true, Endpoint: srv.URL, Bucket: "bucket", Region: "us-east-1", AccessKey: "k", SecretKey: "s"}
	var files []cidutil.Key
	for i := range 501 {
		c, _ := blobRecord(t, fmt.Sprint(i))
		files = append(files, cidutil.KeyOf(c))
	}
	s.deleteS3Blobs(t.Context(), testDid, files)
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(sizes, []int{500, 1}) || !strings.Contains(logs.String(), "AccessDenied") || !strings.Contains(logs.String(), "InvalidRequest") {
		t.Fatalf("batch sizes: %v, logs: %s", sizes, logs.String())
	}
}

// A queued delete that lands after the same file is uploaded again would
// remove the new upload, so the upload is refused until the delete is done.
func TestS3CleanupRefusesUploadDuringDelete(t *testing.T) {
	isolateAWSEnv(t)
	for _, outcome := range []string{"answered", "no answer"} {
		t.Run(outcome, func(t *testing.T) {
			s := newTestServer(t)
			s.repoman = NewRepoMan(s)
			s.evtman = s.newTestEvtman(t)
			account := s.createTestAccount(t, "reupload.test")
			s.seedGenesisRepo(t, account.Did, account.SigningKey)
			previous := s3DeleteSettle
			s3DeleteSettle = 200 * time.Millisecond
			defer func() { s3DeleteSettle = previous }()

			var mu sync.Mutex
			objects := map[string]string{}
			var first sync.Once
			arrived, release := make(chan struct{}), make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				key := strings.TrimPrefix(r.URL.Path, "/bucket/")
				body, _ := io.ReadAll(r.Body)
				mu.Lock()
				defer mu.Unlock()
				switch r.Method {
				case http.MethodPut:
					objects[key] = string(body)
				case http.MethodPost:
					// The SDK retries a request that got no answer.
					mu.Unlock()
					first.Do(func() { close(arrived) })
					<-release
					mu.Lock()
					for k := range objects {
						if strings.Contains(string(body), k) {
							delete(objects, k)
						}
					}
					if outcome == "no answer" {
						// S3 applied the delete but the reply never arrives.
						panic(http.ErrAbortHandler)
					}
					_, _ = io.WriteString(w, `<DeleteResult/>`)
				case http.MethodGet:
					if _, ok := objects[key]; !ok {
						w.WriteHeader(404)
						_, _ = io.WriteString(w, `<Error><Code>NoSuchKey</Code></Error>`)
						return
					}
					_, _ = io.WriteString(w, objects[key])
				}
			}))
			defer srv.Close()
			// Release the held delete even when the test fails early.
			finish := sync.OnceFunc(func() { close(release) })
			defer finish()
			s.s3Config = &S3Config{BlobstoreEnabled: true, Endpoint: srv.URL, Bucket: "bucket", Region: "us-east-1", AccessKey: "k", SecretKey: "s"}
			upload := func() int {
				repo := mustRepoActor(t, s, account.Did)
				e, w := newRequestContext("POST", "/xrpc/com.atproto.repo.uploadBlob", "photo", map[string]string{"Content-Type": "text/plain"})
				e.Set("repo", repo)
				if err := s.handleRepoUploadBlob(e); err != nil {
					t.Fatal(err)
				}
				if w.Code == http.StatusServiceUnavailable && !strings.Contains(w.Body.String(), "BlobPendingDeletion") {
					t.Fatalf("upload: %d %s", w.Code, w.Body.String())
				}
				return w.Code
			}

			c, rec := blobRecord(t, "photo")
			if code := upload(); code != 200 {
				t.Fatalf("first upload: %d", code)
			}
			create := Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("one"), Record: &rec}
			mustApply(t, s, account.Did, create)
			mustApply(t, s, account.Did, Op{Type: OpTypeDelete, Collection: create.Collection, Rkey: create.Rkey})
			<-arrived
			if code := upload(); code != http.StatusServiceUnavailable {
				t.Fatalf("upload during the delete: %d, want 503", code)
			}
			finish()
			s.spaceJobs.wg.Wait()
			if outcome == "no answer" {
				if code := upload(); code != http.StatusServiceUnavailable {
					t.Fatalf("upload after an unanswered delete: %d, want 503", code)
				}
				time.Sleep(2 * s3DeleteSettle)
			}

			if code := upload(); code != 200 {
				t.Fatalf("upload after the delete: %d", code)
			}
			create.Rkey = strPtr("two")
			mustApply(t, s, account.Did, create)
			e, w := newRequestContext("GET", "/xrpc/com.atproto.sync.getBlob?did="+account.Did+"&cid="+c.String(), "", nil)
			if err := s.handleSyncGetBlob(e); err != nil || w.Code != 200 || w.Body.String() != "photo" {
				t.Fatalf("getBlob for the new post: %d %s %v", w.Code, w.Body.String(), err)
			}
		})
	}
}

func TestGetS3BlobKeyLayouts(t *testing.T) {
	isolateAWSEnv(t)

	const (
		did  = "did:plc:oisofpd7lj26yvgiivf3lxsi"
		cstr = "bafkreifq2pczayel2ljghsigxe4bbf7vkwucrtcqtjpmr532o7t65ev2wa"
	)
	c := mustCid(t, cstr)

	tests := []struct {
		name    string
		objects map[string]string
		want    string
		wantErr bool
	}{
		{
			name:    "flat key",
			objects: map[string]string{"blobs/" + did + "/" + cstr: "flat"},
			want:    "flat",
		},
		{
			name:    "key nested under a cid directory",
			objects: map[string]string{"blobs/" + did + "/" + cstr + "/8c8119e0dcc22e219c27ca3082fa3e59": "nested"},
			want:    "nested",
		},
		{
			name: "flat key preferred over nested",
			objects: map[string]string{
				"blobs/" + did + "/" + cstr:                                       "flat",
				"blobs/" + did + "/" + cstr + "/8c8119e0dcc22e219c27ca3082fa3e59": "nested",
			},
			want: "flat",
		},
		{
			name:    "other blobs do not match",
			objects: map[string]string{"blobs/" + did + "/" + cstr + "x/abc": "other", "blobs/did:plc:other/" + cstr + "/abc": "other"},
			wantErr: true,
		},
		{
			name:    "missing",
			objects: map[string]string{},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := fakeS3(t, "bucket", tc.objects)
			s := newTestServer(t)
			s.s3Config = &S3Config{
				BlobstoreEnabled: true,
				Endpoint:         srv.URL,
				Region:           "us-east-1",
				Bucket:           "bucket",
				AccessKey:        "k",
				SecretKey:        "s",
			}

			body, err := s.getS3Blob(context.Background(), did, cidutil.KeyOf(c))
			if tc.wantErr {
				if err == nil {
					body.Close()
					t.Fatal("expected error")
				}
				if !isS3NoSuchKey(err) {
					t.Fatalf("expected NoSuchKey error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("getS3Blob: %v", err)
			}
			defer body.Close()
			got, _ := io.ReadAll(body)
			if string(got) != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestS3ClientCompatibility(t *testing.T) {
	isolateAWSEnv(t)

	t.Run("schemeless_endpoint_defaults_to_https_and_caches_client", func(t *testing.T) {
		s := newTestServer(t)
		s.s3Config = &S3Config{
			BlobstoreEnabled: true,
			Endpoint:         "s3.example.com",
			Region:           "us-east-1",
			Bucket:           "bucket",
			AccessKey:        "k",
			SecretKey:        "s",
		}
		client, err := s.s3Client(t.Context())
		if err != nil {
			t.Fatalf("s3Client: %v", err)
		}
		opts := client.Options()
		if opts.BaseEndpoint == nil || *opts.BaseEndpoint != "https://s3.example.com" {
			t.Fatalf("BaseEndpoint = %v, want https://s3.example.com", opts.BaseEndpoint)
		}
		if !opts.UsePathStyle {
			t.Fatal("expected UsePathStyle for custom endpoint")
		}
		again, err := s.s3Client(t.Context())
		if err != nil {
			t.Fatalf("second s3Client: %v", err)
		}
		if again != client {
			t.Fatal("expected s3Client to reuse cached client for identical config")
		}
		s.s3Config.Region = "eu-west-1"
		rebuilt, err := s.s3Client(t.Context())
		if err != nil {
			t.Fatalf("rebuilt s3Client: %v", err)
		}
		if rebuilt == client || rebuilt.Options().Region != "eu-west-1" {
			t.Fatalf("expected new client after config change, got region %q", rebuilt.Options().Region)
		}
	})

	checkPutHeaders := func(t *testing.T, headers http.Header, contentLength int64, body []byte) {
		t.Helper()
		if contentLength != int64(len(body)) {
			t.Fatalf("Content-Length = %d, want %d", contentLength, len(body))
		}
		if enc := headers.Get("Content-Encoding"); enc != "" {
			t.Fatalf("unexpected Content-Encoding = %q", enc)
		}
		for _, hdr := range []string{"X-Amz-Sdk-Checksum-Algorithm", "X-Amz-Checksum-Crc32", "X-Amz-Trailer"} {
			if v := headers.Get(hdr); v != "" {
				t.Fatalf("unexpected header %s = %q", hdr, v)
			}
		}
		md5Sum := md5.Sum(body)
		wantMD5 := base64.StdEncoding.EncodeToString(md5Sum[:])
		if gotMD5 := headers.Get("Content-Md5"); gotMD5 != wantMD5 {
			t.Fatalf("Content-MD5 = %q, want %q", gotMD5, wantMD5)
		}
		shaSum := sha256.Sum256(body)
		wantSHA := hex.EncodeToString(shaSum[:])
		if gotSHA := headers.Get("X-Amz-Content-Sha256"); gotSHA != wantSHA {
			t.Fatalf("X-Amz-Content-Sha256 = %q, want %q", gotSHA, wantSHA)
		}
	}

	t.Run("https_put_object_blob_retry_and_backup_send_md5_and_signed_sha256", func(t *testing.T) {
		t.Chdir(t.TempDir())
		s := newTestServer(t)
		s.repoman = NewRepoMan(s)
		acct := s.createTestAccount(t, "compat.pds.test")
		previous := http.DefaultTransport
		t.Cleanup(func() { http.DefaultTransport = previous })

		type captured struct {
			headers http.Header
			length  int64
			body    []byte
		}
		var reqs []captured
		failFirst := true
		http.DefaultTransport = backupTransport(func(r *http.Request) (*http.Response, error) {
			defer r.Body.Close()
			body, _ := io.ReadAll(r.Body)
			reqs = append(reqs, captured{headers: r.Header.Clone(), length: r.ContentLength, body: body})
			if failFirst {
				failFirst = false
				return &http.Response{
					StatusCode: http.StatusServiceUnavailable,
					Header:     http.Header{"Content-Type": []string{"application/xml"}},
					Body:       io.NopCloser(strings.NewReader(`<Error><Code>ServiceUnavailable</Code></Error>`)),
					Request:    r,
				}, nil
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
		})
		s.s3Config = &S3Config{
			BlobstoreEnabled: true,
			BackupsEnabled:   true,
			Endpoint:         "https://store.example.com",
			Region:           "us-east-1",
			Bucket:           "bucket",
			AccessKey:        "k",
			SecretKey:        "s",
		}

		const payload = "compat blob payload"
		uploadTestBlob(t, s, acct, payload)
		if len(reqs) != 2 {
			t.Fatalf("blob upload attempts = %d, want 2", len(reqs))
		}
		for i, req := range reqs {
			if string(req.body) != payload {
				t.Fatalf("attempt %d blob body = %q, want %q", i+1, req.body, payload)
			}
			checkPutHeaders(t, req.headers, req.length, req.body)
		}

		reqs = nil
		s.doBackup(t.Context())
		if len(reqs) != 1 || len(reqs[0].body) == 0 {
			t.Fatalf("backup upload requests = %d, want 1 non-empty request", len(reqs))
		}
		checkPutHeaders(t, reqs[0].headers, reqs[0].length, reqs[0].body)
	})

	t.Run("aws_env_region_fips_and_dualstack", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			region   string
			env      map[string]string
			wantHost string
		}{
			{
				name:     "aws_region_fallback",
				region:   "",
				env:      map[string]string{"AWS_REGION": "eu-west-1"},
				wantHost: "bucket.s3.eu-west-1.amazonaws.com",
			},
			{
				name:     "fips_endpoint",
				region:   "us-east-1",
				env:      map[string]string{"AWS_USE_FIPS_ENDPOINT": "true"},
				wantHost: "bucket.s3-fips.us-east-1.amazonaws.com",
			},
			{
				name:     "dualstack_endpoint",
				region:   "us-east-1",
				env:      map[string]string{"AWS_USE_DUALSTACK_ENDPOINT": "true"},
				wantHost: "bucket.s3.dualstack.us-east-1.amazonaws.com",
			},
			{
				name:     "ignores_aws_endpoint_url_s3",
				region:   "us-east-1",
				env:      map[string]string{"AWS_ENDPOINT_URL_S3": "https://override.example.com"},
				wantHost: "bucket.s3.us-east-1.amazonaws.com",
			},
			{
				name:     "ignores_aws_endpoint_url",
				region:   "us-east-1",
				env:      map[string]string{"AWS_ENDPOINT_URL": "https://fallback.example.com"},
				wantHost: "bucket.s3.us-east-1.amazonaws.com",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				for k, v := range tc.env {
					t.Setenv(k, v)
				}
				previous := http.DefaultTransport
				t.Cleanup(func() { http.DefaultTransport = previous })
				var gotHost string
				http.DefaultTransport = backupTransport(func(r *http.Request) (*http.Response, error) {
					gotHost = r.URL.Host
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{},
						Body:       io.NopCloser(strings.NewReader("ok")),
						Request:    r,
					}, nil
				})
				s := newTestServer(t)
				s.s3Config = &S3Config{
					BlobstoreEnabled: true,
					Region:           tc.region,
					Bucket:           "bucket",
					AccessKey:        "k",
					SecretKey:        "s",
				}
				c, _ := blobRecord(t, "env-test")
				body, err := s.getS3Blob(t.Context(), testDid, cidutil.KeyOf(c))
				if err != nil {
					t.Fatalf("getS3Blob: %v", err)
				}
				body.Close()
				if gotHost != tc.wantHost {
					t.Fatalf("host = %q, want %q", gotHost, tc.wantHost)
				}
			})
		}
	})

	t.Run("custom_endpoint_overrides_fips_dualstack_and_missing_profile", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			env  map[string]string
		}{
			{"fips", map[string]string{"AWS_USE_FIPS_ENDPOINT": "true"}},
			{"dualstack", map[string]string{"AWS_USE_DUALSTACK_ENDPOINT": "true"}},
			{"missing_profile", map[string]string{"AWS_PROFILE": "nonexistent-profile"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				for k, v := range tc.env {
					t.Setenv(k, v)
				}
				previous := http.DefaultTransport
				t.Cleanup(func() { http.DefaultTransport = previous })
				var gotHost, gotPath string
				http.DefaultTransport = backupTransport(func(r *http.Request) (*http.Response, error) {
					gotHost = r.URL.Host
					gotPath = r.URL.Path
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     http.Header{},
						Body:       io.NopCloser(strings.NewReader("ok")),
						Request:    r,
					}, nil
				})
				s := newTestServer(t)
				s.s3Config = &S3Config{
					BlobstoreEnabled: true,
					Endpoint:         "https://storage.example.com:444/s3/",
					Region:           "us-east-1",
					Bucket:           "bucket",
					AccessKey:        "k",
					SecretKey:        "s",
				}
				c, _ := blobRecord(t, "custom-endpoint-test")
				body, err := s.getS3Blob(t.Context(), testDid, cidutil.KeyOf(c))
				if err != nil {
					t.Fatalf("getS3Blob: %v", err)
				}
				body.Close()
				wantPath := "/s3/bucket/" + s3BlobKey(testDid, cidutil.KeyOf(c))
				if gotHost != "storage.example.com:444" || gotPath != wantPath {
					t.Fatalf("request = %s %s, want storage.example.com:444 %s", gotHost, gotPath, wantPath)
				}
			})
		}
	})

	t.Run("aws_ca_bundle_trusts_private_ca", func(t *testing.T) {
		c, _ := blobRecord(t, "tls-test")
		key := s3BlobKey(testDid, cidutil.KeyOf(c))
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/bucket/"+key {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = io.WriteString(w, "private-ca-ok")
		}))
		defer srv.Close()

		caPath := filepath.Join(t.TempDir(), "ca.pem")
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
		if err := os.WriteFile(caPath, pemBytes, 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("AWS_CA_BUNDLE", caPath)

		s := newTestServer(t)
		s.s3Config = &S3Config{
			BlobstoreEnabled: true,
			Endpoint:         srv.URL,
			Region:           "us-east-1",
			Bucket:           "bucket",
			AccessKey:        "k",
			SecretKey:        "s",
		}
		body, err := s.getS3Blob(t.Context(), testDid, cidutil.KeyOf(c))
		if err != nil {
			t.Fatalf("getS3Blob with AWS_CA_BUNDLE: %v", err)
		}
		defer body.Close()
		got, _ := io.ReadAll(body)
		if string(got) != "private-ca-ok" {
			t.Fatalf("got %q, want private-ca-ok", got)
		}
	})

	t.Run("retries_four_attempts_like_sdk_v1", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			succeedOn4 bool
		}{
			{"recovers_on_fourth_attempt", true},
			{"stops_after_four_attempts", false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s := newTimedS3Server(t)
				c, _ := blobRecord(t, "retry-test")
				synctest.Test(t, func(t *testing.T) {
					attempts := 0
					http.DefaultTransport = backupTransport(func(r *http.Request) (*http.Response, error) {
						defer r.Body.Close()
						attempts++
						if !tc.succeedOn4 || attempts < 4 {
							return &http.Response{
								StatusCode: http.StatusServiceUnavailable,
								Header:     http.Header{"Content-Type": []string{"application/xml"}},
								Body:       io.NopCloser(strings.NewReader(`<Error><Code>ServiceUnavailable</Code></Error>`)),
								Request:    r,
							}, nil
						}
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     http.Header{"Content-Type": []string{"application/xml"}},
							Body:       io.NopCloser(strings.NewReader(`<DeleteResult/>`)),
							Request:    r,
						}, nil
					})
					if !s.deleteS3Blobs(t.Context(), testDid, []cidutil.Key{cidutil.KeyOf(c)}) {
						t.Fatal("expected answered=true")
					}
					if attempts != 4 {
						t.Fatalf("attempts = %d, want 4", attempts)
					}
				})
			})
		}
	})
}
