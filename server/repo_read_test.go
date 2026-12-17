package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/models"
	"github.com/ipfs/go-cid"
)

func TestGetBlobRequiresPublicReferenceAndMetadata(t *testing.T) {
	isolateAWSEnv(t)
	for _, storage := range []string{"sqlite", "s3", "cdn"} {
		t.Run(storage, func(t *testing.T) {
			s, account := endpointTestServer(t)
			other := s.createTestAccount(t, "other.pds.test")
			const payload = "stored blob bytes"
			c, record := blobRecord(t, payload)
			blob := models.Blob{Did: account.Did, Cid: c.Bytes(), Storage: "sqlite"}
			key := "blobs/" + account.Did + "/" + c.String()
			if storage != "sqlite" {
				blob.Storage = "s3"
				endpoint := fakeS3(t, "bucket", map[string]string{key: payload})
				s.s3Config = &S3Config{BlobstoreEnabled: true, Endpoint: endpoint.URL,
					Bucket: "bucket", Region: "test", AccessKey: "test", SecretKey: "test"}
				if storage == "cdn" {
					s.s3Config.CDNUrl = endpoint.URL + "/bucket"
				}
			}
			if err := s.db.Client().Create(&blob).Error; err != nil {
				t.Fatal(err)
			}
			if storage == "sqlite" {
				if err := s.db.Client().Create(&models.BlobPart{BlobID: blob.ID, Data: []byte(payload)}).Error; err != nil {
					t.Fatal(err)
				}
			}
			get := func(did string) *httptest.ResponseRecorder {
				w := httptest.NewRecorder()
				s.echo.ServeHTTP(w, httptest.NewRequest("GET", "/xrpc/com.atproto.sync.getBlob?did="+did+"&cid="+c.String(), nil))
				return w
			}
			wantMissing := func(did string) {
				t.Helper()
				w := get(did)
				var body map[string]string
				if w.Code != 400 || w.Header().Get("Location") != "" ||
					json.Unmarshal(w.Body.Bytes(), &body) != nil || body["error"] != "BlobNotFound" {
					t.Fatalf("missing blob: %d %s, location=%q", w.Code, w.Body.String(), w.Header().Get("Location"))
				}
			}

			s.repoman = NewRepoMan(s)
			s.evtman = s.newTestEvtman(t)
			s.seedGenesisRepo(t, account.Did, account.SigningKey)
			s.seedGenesisRepo(t, other.Did, other.SigningKey)
			// Neither another account's reference nor this account's other file counts.
			unrelatedCID, unrelated := blobRecord(t, "other file")
			// The other account cannot write a reference to a blob it never
			// uploaded; an import can.
			root, blocks, _ := importFixture(t, other.Did, []string{"app.bsky.feed.post/foreign"}, record)
			if code, msg := callImportRepo(t, s, other, bytes.NewReader(importCAR(t, []cid.Cid{root}, blocks))); code != 200 {
				t.Fatalf("import: %d %s", code, msg)
			}
			if err := s.db.Client().Create(&models.Blob{Did: account.Did, Cid: unrelatedCID.Bytes(), Storage: "sqlite"}).Error; err != nil {
				t.Fatal(err)
			}
			mustApply(t, s, account.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("other"), Record: &unrelated})
			wantMissing(account.Did)
			wantMissing(other.Did)

			mustApply(t, s, account.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("public"), Record: &record})
			w := get(account.Did)
			if storage == "cdn" {
				if w.Code != 307 || w.Header().Get("Location") != s.s3Config.CDNUrl+"/"+key || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("CDN redirect: %d %q", w.Code, w.Header().Get("Location"))
				}
			} else if w.Code != 200 || w.Body.String() != payload {
				t.Fatalf("blob bytes: %d %s", w.Code, w.Body.String())
			} else {
				// The reference getBlob's security headers keep a blob
				// from being sniffed, rendered or run on this origin.
				for k, v := range map[string]string{
					"X-Content-Type-Options":  "nosniff",
					"Content-Security-Policy": "default-src 'none'; sandbox",
					"Content-Disposition":     `attachment; filename="` + c.String() + `"`,
					"Content-Type":            "application/octet-stream",
				} {
					if got := w.Header().Get(k); got != v {
						t.Fatalf("%s = %q, want %q", k, got, v)
					}
				}
			}

			// Leave the public reference and stored payload intact.
			if err := s.db.Client().Delete(&blob).Error; err != nil {
				t.Fatal(err)
			}
			wantMissing(account.Did)
		})
	}
}

func TestInactiveRepoReads(t *testing.T) {
	s, account := endpointTestServer(t)
	s.repoman = NewRepoMan(s)
	blob, record := blobRecord(t, "staged media")
	root, blocks, _ := importFixture(t, account.Did, []string{"app.bsky.feed.post/one"}, record)
	if code, msg := callImportRepo(t, s, account, bytes.NewReader(importCAR(t, []cid.Cid{root}, blocks))); code != 200 {
		t.Fatalf("import: %d %s", code, msg)
	}
	head, err := cid.Cast(mustRepoActor(t, s, account.Did).Root)
	if err != nil {
		t.Fatal(err)
	}
	uploadTestBlob(t, s, account, "staged media")
	cache := identity.NewMemCache(10)
	if err := cache.PutDoc(account.Did, &identity.DidDoc{Id: account.Did}); err != nil {
		t.Fatal(err)
	}
	s.passport = identity.NewPassport(nil, cache)
	owner, err := s.createSession(context.Background(), &mustRepoActor(t, s, account.Did).Repo)
	if err != nil {
		t.Fatal(err)
	}
	other := s.createTestAccount(t, "other.pds.test")
	stranger, err := s.createSession(context.Background(), &mustRepoActor(t, s, other.Did).Repo)
	if err != nil {
		t.Fatal(err)
	}
	s.config.AdminPassword = "test-admin-password"
	s.config.FallbackProxy = ""
	for _, inactive := range []bool{false, true} {
		if err := s.db.Client().Model(&models.Repo{}).Where("did = ?", account.Did).Update("deactivated", inactive).Error; err != nil {
			t.Fatal(err)
		}
		for _, endpoint := range []string{
			"sync.getRepo?did=" + account.Did,
			"sync.getRecord?did=" + account.Did + "&collection=app.bsky.feed.post&rkey=one",
			"sync.getBlocks?did=" + account.Did + "&cids=" + head.String(),
			"sync.getLatestCommit?did=" + account.Did,
			"sync.listBlobs?did=" + account.Did,
			"sync.getBlob?did=" + account.Did + "&cid=" + blob.String(),
			"repo.getRecord?repo=" + account.Did + "&collection=app.bsky.feed.post&rkey=one",
			"repo.listRecords?repo=" + account.Did + "&collection=app.bsky.feed.post",
			"repo.listRecords?repo=" + account.Handle + "&collection=app.bsky.feed.post",
			"repo.listRecords?repo=" + account.Handle + "&collection=app.bsky.feed.post&did=" + other.Did,
			"repo.describeRepo?repo=" + account.Did,
			// repo is an at-identifier: a handle, in any case, names the
			// same account, for the inactive check as for the read.
			"repo.getRecord?repo=" + account.Handle + "&collection=app.bsky.feed.post&rkey=one",
			"repo.getRecord?repo=" + strings.ToUpper(account.Handle) + "&collection=app.bsky.feed.post&rkey=one",
			"repo.listRecords?repo=" + strings.ToUpper(account.Handle) + "&collection=app.bsky.feed.post",
			"repo.describeRepo?repo=" + account.Handle,
			"repo.describeRepo?repo=" + strings.ToUpper(account.Handle),
		} {
			for _, auth := range []string{"anonymous", "owner", "other", "refresh", "invalid", "admin"} {
				t.Run(endpoint+"/"+auth+map[bool]string{true: "/inactive", false: "/active"}[inactive], func(t *testing.T) {
					r := httptest.NewRequest("GET", "/xrpc/com.atproto."+endpoint, nil)
					switch auth {
					case "owner":
						r.Header.Set("Authorization", "Bearer "+owner.AccessToken)
					case "other":
						r.Header.Set("Authorization", "Bearer "+stranger.AccessToken)
					case "refresh":
						r.Header.Set("Authorization", "Bearer "+owner.RefreshToken)
					case "invalid":
						r.Header.Set("Authorization", "Bearer invalid")
					case "admin":
						r.SetBasicAuth("admin", s.config.AdminPassword)
					}
					w := httptest.NewRecorder()
					s.echo.ServeHTTP(w, r)
					sync := strings.HasPrefix(endpoint, "sync.")
					allowed := !inactive || (sync && (auth == "owner" || auth == "admin"))
					if sync && (auth == "refresh" || auth == "invalid") {
						allowed = false // credentials have to be good even where none are needed
					}
					if allowed {
						if w.Code != 200 || w.Body.Len() == 0 {
							t.Fatalf("read: %d %s", w.Code, w.Body.String())
						}
						if strings.HasPrefix(endpoint, "sync.getBlob?") && w.Body.String() != "staged media" {
							t.Fatal("wrong blob payload")
						}
						switch {
						case strings.HasPrefix(endpoint, "repo.getRecord?"):
							var got ComAtprotoRepoGetRecordResponse
							if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
								t.Fatal(err)
							}
							if got.Uri != "at://"+account.Did+"/app.bsky.feed.post/one" || got.Value["embed"] == nil {
								t.Fatalf("wrong record: %s", w.Body.String())
							}
						case strings.HasPrefix(endpoint, "repo.listRecords?"):
							var got ComAtprotoRepoListRecordsResponse
							if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
								t.Fatal(err)
							}
							if len(got.Records) != 1 || got.Records[0].Uri != "at://"+account.Did+"/app.bsky.feed.post/one" {
								t.Fatalf("wrong records: %s", w.Body.String())
							}
						case strings.HasPrefix(endpoint, "repo.describeRepo?"):
							var got ComAtprotoRepoDescribeRepoResponse
							if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
								t.Fatal(err)
							}
							if got.Did != account.Did || len(got.Collections) != 1 || got.Collections[0] != "app.bsky.feed.post" {
								t.Fatalf("wrong description: %s", w.Body.String())
							}
						}
					} else if w.Code < 400 || w.Code >= 500 {
						t.Fatalf("rejection: %d %s", w.Code, w.Body.String())
					} else if auth == "anonymous" || auth == "other" || strings.HasPrefix(endpoint, "repo.") {
						var body map[string]string
						if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
							t.Fatal(err)
						}
						want := "RepoDeactivated"
						if strings.HasPrefix(endpoint, "repo.getRecord") || strings.HasPrefix(endpoint, "repo.listRecords") {
							want = "InvalidRequest"
						}
						if body["error"] != want {
							t.Fatalf("wrong error: %s", w.Body.String())
						}
					}
				})
			}
		}
	}
}

func TestInactiveSyncCredentials(t *testing.T) {
	for _, auth := range []string{"oauth-owner", "oauth-other", "oauth-no-proof", "revoked", "service", "bad-admin", "empty-admin"} {
		t.Run(auth, func(t *testing.T) {
			s, account := endpointTestServer(t)
			root, rev := s.seedGenesisRepo(t, account.Did, account.SigningKey)
			if err := s.db.Client().Model(&models.Repo{}).Where("did = ?", account.Did).Update("deactivated", true).Error; err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest("GET", "/xrpc/com.atproto.sync.getLatestCommit?did="+account.Did, nil)
			switch auth {
			case "oauth-owner", "oauth-other", "oauth-no-proof":
				did := account.Did
				if auth == "oauth-other" {
					did = s.createTestAccount(t, "other.pds.test").Did
				}
				setProxyTestOAuth(t, s, r, did, "atproto")
				if auth == "oauth-no-proof" {
					r.Header.Del("DPoP")
				}
			case "revoked":
				session, err := s.createSession(context.Background(), &mustRepoActor(t, s, account.Did).Repo)
				if err != nil {
					t.Fatal(err)
				}
				if err := s.db.Client().Where("token = ?", session.AccessToken).Delete(&models.Token{}).Error; err != nil {
					t.Fatal(err)
				}
				r.Header.Set("Authorization", "Bearer "+session.AccessToken)
			case "service":
				token := mintServiceAuthToken(t, account.SigningKey, account.Did, s.config.Did, "com.atproto.sync.getLatestCommit", time.Now().Add(time.Minute))
				r.Header.Set("Authorization", "Bearer "+token)
			case "bad-admin":
				s.config.AdminPassword = "correct"
				r.SetBasicAuth("admin", "wrong")
			case "empty-admin":
				s.config.AdminPassword = ""
				r.SetBasicAuth("admin", "")
			}
			w := httptest.NewRecorder()
			s.echo.ServeHTTP(w, r)
			if auth == "oauth-owner" {
				var got ComAtprotoSyncGetLatestCommitResponse
				if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
					t.Fatal(err)
				}
				if w.Code != 200 || got.Cid != root.String() || got.Rev != rev {
					t.Fatalf("owner read: %d %s", w.Code, w.Body.String())
				}
			} else if w.Code < 400 || w.Code >= 500 {
				t.Fatalf("rejection: %d %s", w.Code, w.Body.String())
			}

			w = httptest.NewRecorder()
			s.echo.ServeHTTP(w, httptest.NewRequest("GET", "/xrpc/com.atproto.sync.getRepoStatus?did="+account.Did, nil))
			var status ComAtprotoSyncGetRepoStatusResponse
			if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
				t.Fatal(err)
			}
			if w.Code != 200 || status.Active || status.Status == nil || *status.Status != "deactivated" {
				t.Fatalf("public status: %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestSyncListBlobsPagination(t *testing.T) {
	for _, limit := range []string{"1", "2", "1000", ""} {
		t.Run("limit="+limit, func(t *testing.T) {
			s, account := endpointTestServer(t)
			s.repoman = NewRepoMan(s)
			other := s.createTestAccount(t, "other-blobs.pds.test")
			count := 5
			if limit == "" || limit == "1000" {
				count = 1003
			}
			var want []string
			// References, rather than upload order or timestamps, define the list.
			for i := range count {
				c, record := blobRecord(t, fmt.Sprintf("referenced-%d", i))
				want = append(want, c.String())
				insertTestRecord(t, s, account.Did, "app.bsky.feed.post", fmt.Sprint(i), map[string]any(record))
				if i == 0 {
					insertTestRecord(t, s, account.Did, "app.bsky.feed.post", "duplicate", map[string]any(record))
				}
			}
			sort.Strings(want)
			// Unreferenced uploads, incomplete uploads, another account's records,
			// and space-only references must not enter public sync.
			uploadTestBlob(t, s, account, "unreferenced")
			if err := s.db.Create(t.Context(), &models.Blob{Did: account.Did}, nil).Error; err != nil {
				t.Fatal(err)
			}
			private, record := blobRecord(t, "private")
			insertTestRecord(t, s, other.Did, "app.bsky.feed.post", "foreign", map[string]any(record))
			if err := s.db.Create(t.Context(), &models.SpaceRecordBlob{Did: account.Did, BlobCid: private.String(), RecordUri: "at://" + account.Did + "/com.example.private/one"}, nil).Error; err != nil {
				t.Fatal(err)
			}
			var got []string
			cursor := ""
			for page := 0; ; page++ {
				if page > count {
					t.Fatal("pagination did not terminate")
				}
				w := httptest.NewRecorder()
				s.echo.ServeHTTP(w, httptest.NewRequest("GET", "/xrpc/com.atproto.sync.listBlobs?did="+account.Did+"&limit="+limit+"&cursor="+url.QueryEscape(cursor), nil))
				if w.Code != 200 {
					t.Fatalf("list: %d %s", w.Code, w.Body.String())
				}
				var result ComAtprotoSyncListBlobsResponse
				if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
					t.Fatal(err)
				}
				pageSize := map[string]int{"1": 1, "2": 2, "1000": 1000, "": 500}[limit]
				remaining := len(want) - len(got)
				if len(result.Cids) != min(pageSize, remaining) {
					t.Fatalf("page size = %d; want %d", len(result.Cids), min(pageSize, remaining))
				}
				got = append(got, result.Cids...)
				if len(result.Cids) == 0 {
					if result.Cursor != nil {
						t.Fatal("empty page returned a cursor")
					}
					break
				}
				if result.Cursor == nil || *result.Cursor != result.Cids[len(result.Cids)-1] {
					t.Fatal("nonempty page cursor must be its last CID")
				}
				if *result.Cursor <= cursor {
					t.Fatal("cursor did not advance")
				}
				cursor = *result.Cursor
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("listed CIDs: got %v; want %v", got, want)
			}
			for _, invalid := range []string{"0", "-1", "1001", "not-an-integer"} {
				w := httptest.NewRecorder()
				s.echo.ServeHTTP(w, httptest.NewRequest("GET", "/xrpc/com.atproto.sync.listBlobs?did="+account.Did+"&limit="+invalid, nil))
				if w.Code != 400 {
					t.Fatalf("invalid limit %q: %d", invalid, w.Code)
				}
			}
		})
	}
}

func TestSyncListBlobsAfterUpgrade(t *testing.T) {
	s, account := endpointTestServer(t)
	// More than one backfill batch, including a malformed last record. A
	// failed upgrade must not start serving an incomplete list.
	for i := range 2051 {
		_, record := blobRecord(t, fmt.Sprintf("legacy-%d", i))
		insertTestRecord(t, s, account.Did, "app.bsky.feed.post", fmt.Sprintf("%06d", i), map[string]any(record))
	}
	if err := s.db.Client().Model(&models.Record{}).Where("did = ? AND rkey = ?", account.Did, "002050").Update("value", []byte{0xff}).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.migratePublicBlobIndexes(t.Context()); err == nil {
		t.Fatal("upgrade accepted malformed legacy record")
	}
	// Repair the bad record and resume. Previously committed batches must
	// neither duplicate references nor omit the remaining records.
	if err := s.db.Client().Where("did = ? AND rkey = ?", account.Did, "002050").Delete(&models.Record{}).Error; err != nil {
		t.Fatal(err)
	}
	_, record := blobRecord(t, "legacy-2050")
	insertTestRecord(t, s, account.Did, "app.bsky.feed.post", "002050", map[string]any(record))
	if err := s.migratePublicBlobIndexes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.migratePublicBlobIndexes(t.Context()); err != nil {
		t.Fatalf("repeat upgrade: %v", err)
	}
	// An ordinary listing must finish even while a writer holds the mutex.
	release := sync.OnceFunc(s.lockRepoWrite(account.Did))
	defer release()
	var got []string
	cursor := ""
	for range 4 {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/xrpc/com.atproto.sync.listBlobs?did="+account.Did+"&limit=1000&cursor="+url.QueryEscape(cursor), nil)
		done := make(chan struct{})
		go func() {
			s.echo.ServeHTTP(w, r)
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			release()
			<-done
			t.Fatal("listing waited for the repository write lock")
		}
		if w.Code != 200 {
			t.Fatalf("upgraded list: %d %s", w.Code, w.Body.String())
		}
		var result ComAtprotoSyncListBlobsResponse
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		got = append(got, result.Cids...)
		if result.Cursor == nil {
			break
		}
		cursor = *result.Cursor
	}
	var want []string
	for i := range 2051 {
		c, _ := blobRecord(t, fmt.Sprintf("legacy-%d", i))
		want = append(want, c.String())
	}
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("upgraded enumeration: got %d CIDs, want %d in sorted order", len(got), len(want))
	}
}
