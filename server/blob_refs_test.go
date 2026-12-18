package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/models"
	"github.com/ipfs/go-cid"
	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/cbor"
	"github.com/mattn/go-sqlite3"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func blobRecord(t *testing.T, payload string) (cbor.CID, MarshalableMap) {
	t.Helper()
	c := cbor.ComputeCID(cbor.CodecRaw, []byte(payload))
	blob := lexdata.Blob{Ref: lexdata.CIDLink(c), MimeType: "text/plain", Size: int64(len(payload))}
	return c, MarshalableMap{"$type": "app.bsky.feed.post", "embed": map[string]any{
		"images": []any{map[string]any{"image": blob}, map[string]any{"image": blob}},
	}}
}

func uploadTestBlob(t *testing.T, s *Server, account *testAccount, payload string) {
	t.Helper()
	repo, err := s.getRepoActorByDid(context.Background(), account.Did)
	if err != nil {
		t.Fatal(err)
	}
	c, w := newRequestContext("POST", "/xrpc/com.atproto.repo.uploadBlob", payload, map[string]string{"Content-Type": "text/plain"})
	c.Set("repo", repo)
	if err := s.handleRepoUploadBlob(c); err != nil || w.Code != 200 {
		t.Fatalf("upload: %d %s %v", w.Code, w.Body.String(), err)
	}
}

func assertBlobRefs(t *testing.T, s *Server, did string, c cbor.CID, want int) {
	t.Helper()
	var blobs []models.Blob
	if err := s.db.Client().Where("did = ? AND cid = ?", did, c.Bytes()).Find(&blobs).Error; err != nil {
		t.Fatal(err)
	}
	if len(blobs) == 0 {
		t.Fatal("blob missing")
	}
	for _, blob := range blobs {
		if blob.RefCount != want {
			t.Fatalf("blob ref_count = %d, want %d", blob.RefCount, want)
		}
	}
}

func assertListedBlobs(t *testing.T, s *Server, did string, cids ...cbor.CID) {
	t.Helper()
	e, w := newRequestContext("GET", "/xrpc/com.atproto.sync.listBlobs?did="+did, "", nil)
	if err := s.handleSyncListBlobs(e); err != nil || w.Code != 200 {
		t.Fatalf("list blobs: %d %s %v", w.Code, w.Body.String(), err)
	}
	var got ComAtprotoSyncListBlobsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := make([]string, 0, len(cids))
	for _, c := range cids {
		want = append(want, c.String())
	}
	sort.Strings(want)
	if !reflect.DeepEqual(got.Cids, want) {
		t.Fatalf("listed blobs = %v, want %v", got.Cids, want)
	}
}

func assertBlobsSince(t *testing.T, s *Server, did, since string, cids ...cbor.CID) {
	t.Helper()
	want := make([]string, 0, len(cids))
	for _, c := range cids {
		want = append(want, c.String())
	}
	sort.Strings(want)
	got := make([]string, 0)
	cursor := ""
	for {
		e, w := newRequestContext("GET", "/xrpc/com.atproto.sync.listBlobs?did="+did+"&since="+url.QueryEscape(since)+"&limit=1&cursor="+url.QueryEscape(cursor), "", nil)
		if err := s.handleSyncListBlobs(e); err != nil || w.Code != 200 {
			t.Fatalf("list since %q: %d %s %v", since, w.Code, w.Body.String(), err)
		}
		var page ComAtprotoSyncListBlobsResponse
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		if len(page.Cids) == 0 {
			if page.Cursor != nil {
				t.Fatal("empty page has a cursor")
			}
			break
		}
		got = append(got, page.Cids...)
		if len(page.Cids) != 1 || len(got) > len(want) || page.Cursor == nil || *page.Cursor != page.Cids[0] || *page.Cursor <= cursor {
			t.Fatalf("unexpected incremental page: %+v; want %v", page, want)
		}
		cursor = *page.Cursor
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("since %s: got %v, want %v", since, got, want)
	}
}

func TestSyncListBlobsSince(t *testing.T) {
	s := newTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	account := s.createTestAccount(t, "since.pds.test")
	s.seedGenesisRepo(t, account.Did, account.SigningKey)
	a, first := blobRecord(t, "first")
	b, second := blobRecord(t, "second")
	uploadTestBlob(t, s, account, "first")
	uploadTestBlob(t, s, account, "second")
	mustApply(t, s, account.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("first"), Record: &first})
	_, r1 := publicBlobIndexRev(t, s, account.Did)
	mustApply(t, s, account.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("second"), Record: &second})
	_, r2 := publicBlobIndexRev(t, s, account.Did)
	other := s.createTestAccount(t, "other-since.pds.test")
	s.seedGenesisRepo(t, other.Did, other.SigningKey)
	_, unrelated := blobRecord(t, "other account")
	uploadTestBlob(t, s, other, "other account")
	mustApply(t, s, other.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("other"), Record: &unrelated})
	assertBlobsSince(t, s, account.Did, "", a, b)
	assertBlobsSince(t, s, account.Did, r1, b)
	assertBlobsSince(t, s, account.Did, atmos.NewTIDFromInteger(atmos.TID(r2).Integer()-1).String(), b)
	assertBlobsSince(t, s, account.Did, r2)
	// An update counts even when its blob is unchanged. Shared references
	// are deduplicated, and deleting the new reference restores the boundary.
	mustApply(t, s, account.Did, Op{Type: OpTypeUpdate, Collection: "app.bsky.feed.post", Rkey: strPtr("first"), Record: &first}, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("shared"), Record: &second})
	assertBlobsSince(t, s, account.Did, r2, a, b)
	mustApply(t, s, account.Did, Op{Type: OpTypeDelete, Collection: "app.bsky.feed.post", Rkey: strPtr("shared")})
	assertBlobsSince(t, s, account.Did, r2, a)
	mustApply(t, s, account.Did, Op{Type: OpTypeDelete, Collection: "app.bsky.feed.post", Rkey: strPtr("first")})
	assertBlobsSince(t, s, account.Did, r2)
	for _, bad := range []string{"not-a-tid", "3", "zzzzzzzzzzzzz", "3lllllllllll0"} {
		e, w := newRequestContext("GET", "/xrpc/com.atproto.sync.listBlobs?did="+account.Did+"&since="+url.QueryEscape(bad), "", nil)
		if err := s.handleSyncListBlobs(e); err != nil || w.Code != 400 {
			t.Fatalf("invalid since %q: %d %v", bad, w.Code, err)
		}
	}
}

// References from before revs were recorded get one at startup. Without it
// every listing since a rev repeated them all.
func TestSyncListBlobsUnknownRevisions(t *testing.T) {
	s := newTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	account := s.createTestAccount(t, "unknown-revisions.pds.test")
	migrator := s.db.Client().Migrator()
	t.Run("fresh-index", func(t *testing.T) {
		if migrator.HasIndex(&models.PublicBlobRef{}, "idx_public_blob_did_cid") || !migrator.HasIndex(&models.PublicBlobRef{}, "idx_public_blob_did_cid_rev") {
			t.Fatal("fresh schema must have only the covering blob index")
		}
	})
	s.seedGenesisRepo(t, account.Did, account.SigningKey)
	blob, record := blobRecord(t, "legacy reference")
	uploadTestBlob(t, s, account, "legacy reference")
	mustApply(t, s, account.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("one"), Record: &record})
	_, before := publicBlobIndexRev(t, s, account.Did)
	// Exercise the real schema upgrade with existing reference rows and a
	// matching completeness marker, not just a fresh database's default.
	if err := s.db.Client().Migrator().DropTable(&models.PublicBlobRef{}); err != nil {
		t.Fatal(err)
	}
	if err := s.db.Exec(t.Context(), "CREATE TABLE public_blob_refs (did TEXT, nsid TEXT, rkey TEXT, blob_cid TEXT, PRIMARY KEY (did, nsid, rkey, blob_cid))", nil).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Exec(t.Context(), "CREATE INDEX idx_public_blob_did_cid ON public_blob_refs (did, blob_cid)", nil).Error; err != nil {
		t.Fatal(err)
	}
	legacyInsert := func() {
		t.Helper()
		if err := s.db.Exec(t.Context(), "INSERT INTO public_blob_refs (did, nsid, rkey, blob_cid) VALUES (?, ?, ?, ?)", nil, account.Did, "app.bsky.feed.post", "one", blob.String()).Error; err != nil {
			t.Fatal(err)
		}
	}
	legacyInsert()
	if err := s.migratePublicBlobIndexes(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !migrator.HasIndex(&models.PublicBlobRef{}, "idx_public_blob_did_cid") {
		t.Fatal("removed the old index before its replacement existed")
	}
	if err := s.db.Client().AutoMigrate(&models.PublicBlobRef{}); err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"upgraded", "old-writer"} {
		t.Run(phase, func(t *testing.T) {
			if err := s.migratePublicBlobIndexes(t.Context()); err != nil {
				t.Fatal(err)
			}
			if migrator.HasIndex(&models.PublicBlobRef{}, "idx_public_blob_did_cid") || !migrator.HasIndex(&models.PublicBlobRef{}, "idx_public_blob_did_cid_rev") {
				t.Fatal("upgrade must replace the old index with the covering index")
			}
			// The reference counts as made at the repo's rev when it was found.
			assertBlobsSince(t, s, account.Did, atmos.NewTIDFromInteger(atmos.TID(before).Integer()-1).String(), blob)
			assertBlobsSince(t, s, account.Did, before)
			assertBlobsSince(t, s, account.Did, "3zzzzzzzzzzzz")
			// A new edit gives this reference known history again.
			mustApply(t, s, account.Did, Op{Type: OpTypeUpdate, Collection: "app.bsky.feed.post", Rkey: strPtr("one"), Record: &record})
			_, after := publicBlobIndexRev(t, s, account.Did)
			assertBlobsSince(t, s, account.Did, before, blob)
			assertBlobsSince(t, s, account.Did, after)
			before = after
		})
		// The previous writer recreates rows without supplying a revision.
		if err := s.db.Client().Where("did = ?", account.Did).Delete(&models.PublicBlobRef{}).Error; err != nil {
			t.Fatal(err)
		}
		legacyInsert()
	}
}

func TestBlobReferencesWithoutRevOnEachDatabase(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		c := publishBlob(t, s, acct, "legacy reference", "text/plain")
		empty := s.createTestAccount(t, "empty.pds.test")
		_, rev := publicBlobIndexRev(t, s, acct.Did)
		for _, stmt := range []string{
			"UPDATE public_blob_refs SET rev = ''",
			"UPDATE repos SET rev = NULL WHERE did = '" + empty.Did + "'",
			// The commit has the rev that counts.
			"UPDATE repos SET rev = '3222222222222' WHERE did = '" + acct.Did + "'",
			"UPDATE public_blob_indices SET rev = '3222222222222' WHERE did = '" + acct.Did + "'",
			"INSERT INTO public_blob_refs (did, nsid, rkey, blob_cid, rev) VALUES ('" + empty.Did + "', 'a.b.c', 'x', 'x', ''), ('did:plc:gone', 'a.b.c', 'x', 'x', '')",
		} {
			if err := s.db.Exec(t.Context(), stmt, nil).Error; err != nil {
				t.Fatal(err)
			}
		}
		for range 2 {
			if err := s.migratePublicBlobIndexes(t.Context()); err != nil {
				t.Fatal(err)
			}
			assertBlobsSince(t, s, acct.Did, "", c)
			assertBlobsSince(t, s, acct.Did, "3222222222222", c)
			assertBlobsSince(t, s, acct.Did, rev)
		}
		if s.db.Client().Dialector.Name() == "sqlite" {
			if plan := sqliteQueryPlan(t, s, undatedBlobRefsQuery, ""); !strings.Contains(plan, "idx_public_blob_refs_undated") {
				t.Errorf("a start reads all references: %s", plan)
			}
		}
	})
}

func TestImportedBlobReferences(t *testing.T) {
	for _, order := range []string{"repo-first", "blob-first"} {
		t.Run(order, func(t *testing.T) {
			s := newTestServer(t)
			s.repoman = NewRepoMan(s)
			s.evtman = s.newTestEvtman(t)
			account := s.createTestAccount(t, "blob-import.pds.test")
			other := s.createTestAccount(t, "other-blob.pds.test")
			const payload = "shared imported image"
			blobCID, rec := blobRecord(t, payload)
			uploadTestBlob(t, s, other, payload)
			if order == "blob-first" {
				uploadTestBlob(t, s, account, payload)
			}
			root, all, _ := importFixture(t, account.Did, []string{"app.bsky.feed.post/one", "app.bsky.feed.post/two"}, rec, rec)
			body := importCAR(t, []cid.Cid{root}, all)
			for range 2 {
				if code, msg := callImportRepo(t, s, account, bytes.NewReader(body)); code != 200 {
					t.Fatalf("import: %d %s", code, msg)
				}
				assertListedBlobs(t, s, account.Did, blobCID)
			}
			repo, err := s.getRepoActorByDid(context.Background(), account.Did)
			if err != nil {
				t.Fatal(err)
			}
			ctx, w := newRequestContext("GET", "/xrpc/com.atproto.repo.listMissingBlobs", "", nil)
			ctx.Set("repo", repo)
			if err := s.handleListMissingBlobs(ctx); err != nil {
				t.Fatal(err)
			}
			var missing ComAtprotoRepoListMissingBlobsResponse
			if err := json.Unmarshal(w.Body.Bytes(), &missing); err != nil {
				t.Fatal(err)
			}
			if order == "repo-first" {
				if len(missing.Blobs) != 1 || missing.Blobs[0].Cid != blobCID.String() {
					t.Fatalf("missing blobs: %+v", missing)
				}
				uploadTestBlob(t, s, account, payload)
			} else if len(missing.Blobs) != 0 {
				t.Fatalf("uploaded blob reported missing: %+v", missing)
			}
			assertBlobRefs(t, s, account.Did, blobCID, 2)
			assertBlobRefs(t, s, other.Did, blobCID, 0)
			// A repeated upload must not reset the existing references.
			uploadTestBlob(t, s, account, payload)
			assertBlobRefs(t, s, account.Did, blobCID, 2)
			var database struct{ File string }
			if err := s.db.Client().Raw("PRAGMA database_list").Scan(&database).Error; err != nil {
				t.Fatal(err)
			}
			pool, err := s.db.Client().DB()
			if err != nil {
				t.Fatal(err)
			}
			if err := pool.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := gorm.Open(sqlite.Open(database.File), &gorm.Config{})
			if err != nil {
				t.Fatal(err)
			}
			s.db = db.NewDB(reopened)
			pool, err = reopened.DB()
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = pool.Close() })
			s.repoman = NewRepoMan(s)
			s.evtman = s.newTestEvtman(t)
			assertBlobRefs(t, s, account.Did, blobCID, 2)
			mustApply(t, s, account.Did, Op{Type: OpTypeDelete, Collection: "app.bsky.feed.post", Rkey: strPtr("one")})
			assertBlobRefs(t, s, account.Did, blobCID, 1)
			assertListedBlobs(t, s, account.Did, blobCID)
			ctx, w = newRequestContext("GET", fmt.Sprintf("/xrpc/com.atproto.sync.getBlob?did=%s&cid=%s", account.Did, blobCID), "", nil)
			if err := s.handleSyncGetBlob(ctx); err != nil || w.Code != 200 || w.Body.String() != payload {
				t.Fatalf("public blob: %d %q %v", w.Code, w.Body.String(), err)
			}
			mustApply(t, s, account.Did, Op{Type: OpTypeUpdate, Collection: "app.bsky.feed.post", Rkey: strPtr("two"), Record: &rec})
			assertBlobRefs(t, s, account.Did, blobCID, 1)
			assertListedBlobs(t, s, account.Did, blobCID)
			mustApply(t, s, account.Did, Op{Type: OpTypeDelete, Collection: "app.bsky.feed.post", Rkey: strPtr("two")})
			assertListedBlobs(t, s, account.Did)
			var count int64
			if err := s.db.Client().Model(&models.Blob{}).Where("did = ?", account.Did).Count(&count).Error; err != nil {
				t.Fatal(err)
			}
			if count != 0 {
				t.Fatal("unreferenced blob was not removed")
			}
			assertBlobRefs(t, s, other.Did, blobCID, 0)
		})
	}
}

func TestBlobReferenceExtraction(t *testing.T) {
	c, rec := blobRecord(t, "nested blob")
	otherCID, other := blobRecord(t, "another blob")
	rec["other"] = map[string]any(other)
	rec["ordinaryLink"] = lexdata.CIDLink(mustCid(t, "bafkreigh2akiscaildc5fyk3eg6s6yxu2o2geslabjmxxmjmwkw2lxqg2e"))
	raw, err := lexdata.EncodeCBOR(rec)
	if err != nil {
		t.Fatal(err)
	}
	got, err := getBlobCidsFromCbor(raw)
	if err != nil || len(got) != 2 || !((got[0] == cidutil.KeyOf(c) && got[1] == cidutil.KeyOf(otherCID)) || (got[0] == cidutil.KeyOf(otherCID) && got[1] == cidutil.KeyOf(c))) {
		t.Fatalf("blob refs = %v, %v; want one reference per record", got, err)
	}
}

func TestBlobCleanupChecksExistingRecords(t *testing.T) {
	s := newTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	account := s.createTestAccount(t, "old-refs.pds.test")
	s.seedGenesisRepo(t, account.Did, account.SigningKey)
	c, rec := blobRecord(t, "old payload")
	uploadTestBlob(t, s, account, "old payload")
	for _, key := range []string{"one", "two"} {
		mustApply(t, s, account.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: &key, Record: &rec})
	}
	if err := s.db.Client().Model(&models.Blob{}).Where("did = ?", account.Did).Update("ref_count", 1).Error; err != nil {
		t.Fatal(err)
	}
	mustApply(t, s, account.Did, Op{Type: OpTypeDelete, Collection: "app.bsky.feed.post", Rkey: strPtr("one")})
	assertBlobRefs(t, s, account.Did, c, 1)
}

func TestImportBlobRefsRollbackAndReplacement(t *testing.T) {
	for _, fail := range []string{"public_blob_refs", "blobs", "repos", "none"} {
		t.Run(fail, func(t *testing.T) {
			s := newTestServer(t)
			s.repoman = NewRepoMan(s)
			s.evtman = s.newTestEvtman(t)
			account := s.createTestAccount(t, "rollback-blobs.pds.test")
			s.seedGenesisRepo(t, account.Did, account.SigningKey)
			oldCID, old := blobRecord(t, "old")
			newCID, replacement := blobRecord(t, "new")
			uploadTestBlob(t, s, account, "old")
			uploadTestBlob(t, s, account, "new")
			mustApply(t, s, account.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("old"), Record: &old})
			before := importState(t, s, account.Did)
			// Going back writes the old record again. When it was written is then
			// only known from its block.
			for _, b := range before.Blocks {
				if b.Rev == before.Repo.Rev {
					before.Records[0].CreatedAt = b.Rev
				}
			}
			if fail != "none" {
				event := "UPDATE"
				if fail == "public_blob_refs" {
					event = "INSERT"
				}
				if err := s.db.Exec(context.Background(), "CREATE TRIGGER fail_blob_import BEFORE "+event+" ON "+fail+" BEGIN SELECT RAISE(ABORT, 'test failure'); END", nil).Error; err != nil {
					t.Fatal(err)
				}
			}
			root, all, _ := importFixture(t, account.Did, []string{"app.bsky.feed.post/new"}, replacement)
			status, msg := callImportRepo(t, s, account, bytes.NewReader(importCAR(t, []cid.Cid{root}, all)))
			if fail != "none" {
				if fail == "public_blob_refs" {
					// Going back failed too. It succeeds once the database works.
					if !s.repoGates.broken(account.Did) {
						t.Fatal("the repo is open to readers")
					}
				}
				if err := s.db.Exec(context.Background(), "DROP TRIGGER fail_blob_import", nil).Error; err != nil {
					t.Fatal(err)
				}
				if err := s.settleImports(context.Background()); err != nil {
					t.Fatal(err)
				}
				if status != 500 || !reflect.DeepEqual(before, importState(t, s, account.Did)) {
					t.Fatalf("failed import changed state: %d %s", status, msg)
				}
				assertListedBlobs(t, s, account.Did, oldCID)
			} else {
				if status != 200 {
					t.Fatalf("import: %d %s", status, msg)
				}
				assertBlobRefs(t, s, account.Did, oldCID, 0)
				assertBlobRefs(t, s, account.Did, newCID, 1)
				assertListedBlobs(t, s, account.Did, newCID)
				if indexRev, repoRev := publicBlobIndexRev(t, s, account.Did); indexRev != repoRev {
					t.Fatalf("import left index at rev %q, repo at %q", indexRev, repoRev)
				}
				root, all, _ = importFixture(t, account.Did, nil)
				if status, _ := callImportRepo(t, s, account, bytes.NewReader(importCAR(t, []cid.Cid{root}, all))); status != 200 {
					t.Fatalf("empty import: %d", status)
				}
				assertBlobRefs(t, s, account.Did, newCID, 0)
				assertListedBlobs(t, s, account.Did)
			}
		})
	}
}

func TestBlobReferencesWithinWriteBatch(t *testing.T) {
	s := newTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	account := s.createTestAccount(t, "batch-blobs.pds.test")
	s.seedGenesisRepo(t, account.Did, account.SigningKey)
	c, rec := blobRecord(t, "moved blob")
	uploadTestBlob(t, s, account, "moved blob")
	mustApply(t, s, account.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("old"), Record: &rec})
	mustApply(t, s, account.Did,
		Op{Type: OpTypeDelete, Collection: "app.bsky.feed.post", Rkey: strPtr("old")},
		Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("new"), Record: &rec},
		Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("temporary"), Record: &rec},
		Op{Type: OpTypeDelete, Collection: "app.bsky.feed.post", Rkey: strPtr("temporary")},
	)
	assertBlobRefs(t, s, account.Did, c, 1)
	ctx, w := newRequestContext("GET", fmt.Sprintf("/xrpc/com.atproto.sync.getBlob?did=%s&cid=%s", account.Did, c), "", nil)
	if err := s.handleSyncGetBlob(ctx); err != nil || w.Code != 200 || w.Body.String() != "moved blob" {
		t.Fatalf("public blob: %d %q %v", w.Code, w.Body.String(), err)
	}
}

func TestIndexRecordsConcurrentSQLiteWriter(t *testing.T) {
	s := newTestServer(t)
	s.repoman = NewRepoMan(s)
	account := s.createTestAccount(t, "concurrent-index.pds.test")
	c, rec := blobRecord(t, "indexed blob")
	uploadTestBlob(t, s, account, "indexed blob")
	raw, err := lexdata.EncodeCBOR(rec)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pool, err := s.db.Client().DB()
	if err != nil {
		t.Fatal(err)
	}
	pool.SetMaxOpenConns(2)
	other, err := pool.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.ExecContext(ctx, "PRAGMA busy_timeout = 0"); err != nil {
		t.Fatal(err)
	}
	paused, resume := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	if err := watched(s.db.Client()).Callback().Raw().Before("gorm:raw").Register("pause-index-insert", func(tx *gorm.DB) {
		if strings.HasPrefix(tx.Statement.SQL.String(), "INSERT INTO records") {
			close(paused)
			select {
			case <-resume:
			case <-ctx.Done():
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- s.db.Transaction(ctx, func(tx *db.DB) error {
			_, _, err := indexRecords(ctx, tx, account.Did, "", []models.Record{{Did: account.Did, Nsid: "app.bsky.feed.post", Rkey: "one", Cid: c.String(), Value: raw}}, nil, nil)
			return err
		})
	}()
	select {
	case <-paused:
	case err := <-done:
		t.Fatalf("index did not reach insert: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	_, competingErr := other.ExecContext(ctx, "INSERT INTO blobs (did, ref_count) VALUES (?, 0)", "did:web:unrelated.test")
	release()
	if err := <-done; err != nil {
		t.Fatalf("index failed after concurrent writer: %v", err)
	}
	var busy sqlite3.Error
	if !errors.As(competingErr, &busy) || busy.Code != sqlite3.ErrBusy {
		t.Fatalf("index did not reserve SQLite write intent: %v", competingErr)
	}
	if _, err := other.ExecContext(ctx, "INSERT INTO blobs (did, ref_count) VALUES (?, 0)", "did:web:unrelated.test"); err != nil {
		t.Fatalf("writer failed after indexing committed: %v", err)
	}
	assertBlobRefs(t, s, account.Did, c, 1)
	var record models.Record
	if err := s.db.Client().Where("did = ? AND rkey = ?", account.Did, "one").First(&record).Error; err != nil || !bytes.Equal(record.Value, raw) {
		t.Fatalf("indexed record missing or changed: %v", err)
	}
}

func TestUploadPublicationSerializesWithImport(t *testing.T) {
	s := newTestServer(t)
	s.repoman = NewRepoMan(s)
	account := s.createTestAccount(t, "upload-import.pds.test")
	s.seedGenesisRepo(t, account.Did, account.SigningKey)
	repo, err := s.getRepoActorByDid(context.Background(), account.Did)
	if err != nil {
		t.Fatal(err)
	}
	const payload = "concurrent imported blob"
	blobCID, rec := blobRecord(t, payload)
	root, all, _ := importFixture(t, account.Did, []string{"app.bsky.feed.post/one", "app.bsky.feed.post/two"}, rec, rec)
	upload, uploadResponse := newRequestContext("POST", "/xrpc/com.atproto.repo.uploadBlob", payload, nil)
	upload.Set("repo", repo)
	importRequest, importResponse := newRequestContext("POST", "/xrpc/com.atproto.repo.importRepo", "", map[string]string{"Content-Type": "application/vnd.ipld.car", "Content-Length": "1"})
	importRequest.Set("repo", repo)
	importRequest.Request().Body = io.NopCloser(bytes.NewReader(importCAR(t, []cid.Cid{root}, all)))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	upload.SetRequest(upload.Request().WithContext(ctx))
	importRequest.SetRequest(importRequest.Request().WithContext(ctx))
	paused, resume := make(chan struct{}), make(chan struct{})
	release := sync.OnceFunc(func() { close(resume) })
	defer release()
	if err := watched(s.db.Client()).Callback().Row().Before("gorm:row").Register("pause-upload-publication", func(tx *gorm.DB) {
		if strings.HasPrefix(tx.Statement.SQL.String(), "INSERT INTO blobs ") {
			close(paused)
			select {
			case <-resume:
			case <-ctx.Done():
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	uploadDone := make(chan error, 1)
	go func() { uploadDone <- s.handleRepoUploadBlob(upload) }()
	select {
	case <-paused:
	case err := <-uploadDone:
		t.Fatalf("upload did not reach publication: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	importDone := make(chan error, 1)
	go func() { importDone <- s.handleRepoImportRepo(importRequest) }()
	select {
	case err := <-importDone:
		release()
		<-uploadDone
		t.Fatalf("import finished before upload publication: %d %v", importResponse.Code, err)
	case <-time.After(100 * time.Millisecond):
	}
	release()
	if err := <-uploadDone; err != nil || uploadResponse.Code != 200 {
		t.Fatalf("upload: %d %v", uploadResponse.Code, err)
	}
	if err := <-importDone; err != nil || importResponse.Code != 200 {
		t.Fatalf("import: %d %v", importResponse.Code, err)
	}
	assertBlobRefs(t, s, account.Did, blobCID, 2)
	get, response := newRequestContext("GET", fmt.Sprintf("/xrpc/com.atproto.sync.getBlob?did=%s&cid=%s", account.Did, blobCID), "", nil)
	if err := s.handleSyncGetBlob(get); err != nil || response.Code != 200 || response.Body.String() != payload {
		t.Fatalf("public blob: %d %q %v", response.Code, response.Body.String(), err)
	}
}

func publicBlobIndexRev(t *testing.T, s *Server, did string) (string, string) {
	t.Helper()
	var index models.PublicBlobIndex
	if err := s.db.Client().Where("did = ?", did).Take(&index).Error; err != nil {
		t.Fatal(err)
	}
	repo, err := s.getRepoActorByDid(context.Background(), did)
	if err != nil {
		t.Fatal(err)
	}
	return index.Rev, repo.Rev
}

// An older build does not maintain the public blob index. If it wrote records
// after this version ran (a rollback, then a roll-forward), the index no longer
// matches the repository: startup must rebuild it rather than trust it, or a
// blob a record still references could be listed as absent and collected.
func TestPublicBlobIndexRebuildsAfterRollback(t *testing.T) {
	s := newTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	account := s.createTestAccount(t, "rollback.pds.test")
	s.seedGenesisRepo(t, account.Did, account.SigningKey)
	keptCID, kept := blobRecord(t, "kept")
	uploadTestBlob(t, s, account, "kept")
	uploadTestBlob(t, s, account, "gone")
	mustApply(t, s, account.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("kept"), Record: &kept})
	goneCID, gone := blobRecord(t, "gone")
	mustApply(t, s, account.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("gone"), Record: &gone})
	indexRev, commitRev := publicBlobIndexRev(t, s, account.Did)
	if indexRev != commitRev {
		t.Fatalf("write left index at rev %q, repo at %q", indexRev, commitRev)
	}
	assertListedBlobs(t, s, account.Did, keptCID, goneCID)

	// A restart with an up-to-date index keeps it.
	if err := s.migratePublicBlobIndexes(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertListedBlobs(t, s, account.Did, keptCID, goneCID)

	// The older build deletes one record and adds another, advancing the rev
	// without touching public_blob_refs.
	addedCID, added := blobRecord(t, "added")
	insertTestRecord(t, s, account.Did, "app.bsky.feed.post", "added", map[string]any(added))
	if err := s.db.Client().Where("did = ? AND rkey = ?", account.Did, "gone").Delete(&models.Record{}).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.db.Exec(context.Background(), "UPDATE repos SET rev = ? WHERE did = ?", nil, "3zzzzzzzzzzzz", account.Did).Error; err != nil {
		t.Fatal(err)
	}

	if err := s.migratePublicBlobIndexes(t.Context()); err != nil {
		t.Fatal(err)
	}
	assertListedBlobs(t, s, account.Did, keptCID, addedCID)
	assertBlobsSince(t, s, account.Did, atmos.NewTIDFromInteger(atmos.TID(commitRev).Integer()-1).String(), keptCID, addedCID)
	assertBlobsSince(t, s, account.Did, commitRev)
	if indexRev, repoRev := publicBlobIndexRev(t, s, account.Did); indexRev != repoRev {
		t.Fatalf("rebuild left index at rev %q, repo at %q", indexRev, repoRev)
	}
}

// rawCID is the CID of a raw blob payload.
func rawCID(b []byte) (cbor.CID, error) { return cbor.ComputeCID(cbor.CodecRaw, b), nil }
