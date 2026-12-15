package server

import (
	"bytes"
	"encoding/json"
	"github.com/labstack/echo/v4"
	"net/http"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/models"
)

// TestUnreadableStoredRecordTolerated: a record the previous version stored
// but the current reader refuses (here a CIDv0 $link, which indigo atdata
// accepted from client JSON) must not break listing, account status, the
// public blob index, updates or deletes, and its blobs must never be
// released on a guess.
func TestUnreadableStoredRecordTolerated(t *testing.T) {
	s := newTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	account := s.createTestAccount(t, "legacy.pds.test")
	attachStatusDID(t, s, account, account.Did, "valid")
	s.seedGenesisRepo(t, account.Did, account.SigningKey)

	const payload = "blob held by the unreadable record"
	blobCID, err := rawCID([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	uploadTestBlob(t, s, account, payload)
	good := func(title string) []byte {
		b, err := lexdata.EncodeCBOR(map[string]any{
			"$type": "x.y.record",
			"title": title,
			"img":   lexdata.Blob{Ref: lexdata.CIDLink(blobCID), MimeType: "text/plain", Size: int64(len(payload))},
		})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	const coll = "x.y.record"
	carBytes := importRawCAR(t, account.Did, map[string][]byte{
		coll + "/3lrixycsskm2a": good("a"),
		coll + "/3lrixycsskm2b": good("b"),
	})
	if code, msg := callImportRepo(t, s, account, bytes.NewReader(carBytes)); code != 200 {
		t.Fatalf("import: %d %s", code, msg)
	}
	assertBlobRefs(t, s, account.Did, blobCID, 2)

	// What the previous version stored for a client write with a CIDv0 link
	// (atdata.UnmarshalJSON then atdata.MarshalCBOR).
	old, err := atdata.UnmarshalJSON([]byte(`{"$type":"x.y.record","title":"a","l":{"$link":"QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"},"img":{"$type":"blob","ref":{"$link":"` + blobCID.String() + `"},"mimeType":"text/plain","size":34}}`))
	if err != nil {
		t.Fatal(err)
	}
	oldBytes, err := atdata.MarshalCBOR(old)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lexdata.DecodeStoredRecord(oldBytes); err == nil {
		t.Fatal("fixture is readable; it no longer tests anything")
	}
	if err := s.db.Client().Model(&models.Record{}).Where("did = ? AND nsid = ? AND rkey = ?", account.Did, coll, "3lrixycsskm2a").
		Update("value", oldBytes).Error; err != nil {
		t.Fatal(err)
	}

	// listRecords leaves it out and serves the rest.
	e, rec := newRequestContext(http.MethodGet, "/xrpc/com.atproto.repo.listRecords?repo="+account.Did+"&collection="+coll, "", nil)
	if err := s.handleListRecords(e); err != nil || rec.Code != 200 {
		t.Fatalf("listRecords: %d %s %v", rec.Code, rec.Body.String(), err)
	}
	var list ComAtprotoRepoListRecordsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Records) != 1 || list.Records[0].Uri != "at://"+account.Did+"/"+coll+"/3lrixycsskm2b" {
		t.Fatalf("listRecords = %+v", list.Records)
	}

	// Account status counts blobs without failing, including the unreadable
	// record's.
	checkAccountStatus(t, s, account)

	// The public blob index can be rebuilt from scratch (startup path).
	if err := s.db.Client().Where("did = ?", account.Did).Delete(&models.PublicBlobIndex{}).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.preparePublicBlobIndex(t.Context(), account.Did); err != nil {
		t.Fatalf("rebuilding public blob index: %v", err)
	}

	// The scan still finds the unreadable record's blob: both references
	// are counted after the rebuild.
	assertBlobRefs(t, s, account.Did, blobCID, 2)
	var indexed int64
	if err := s.db.Client().Model(&models.PublicBlobRef{}).Where("did = ? AND blob_cid = ?", account.Did, blobCID.String()).Count(&indexed).Error; err != nil {
		t.Fatal(err)
	}
	if indexed != 2 {
		t.Fatalf("public blob refs = %d, want 2", indexed)
	}

	post := func(handler func(echo.Context) error, path string, body map[string]any) {
		t.Helper()
		b, _ := json.Marshal(body)
		e, rec := newRequestContext(http.MethodPost, path, string(b), nil)
		e.Set("repo", mustRepoActor(t, s, account.Did))
		e.Set("credentialKind", credentialLegacyAccess)
		if err := handler(e); err != nil || rec.Code != 200 {
			t.Fatalf("%s: %d %s %v", path, rec.Code, rec.Body.String(), err)
		}
	}
	blobExists := func() bool {
		var n int64
		if err := s.db.Client().Model(&models.Blob{}).Where("did = ? AND cid = ?", account.Did, blobCID.Bytes()).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n > 0
	}

	// Deleting the readable record must not free the blob the unreadable
	// one still names.
	post(s.handleDeleteRecord, "/xrpc/com.atproto.repo.deleteRecord", map[string]any{"repo": account.Did, "collection": coll, "rkey": "3lrixycsskm2b"})
	if !blobExists() {
		t.Fatal("blob freed while the unreadable record still references it")
	}
	assertBlobRefs(t, s, account.Did, blobCID, 1)

	// Updating the unreadable record succeeds and releases its blob, which
	// nothing references any more.
	post(s.handlePutRecord, "/xrpc/com.atproto.repo.putRecord", map[string]any{
		"repo": account.Did, "collection": coll, "rkey": "3lrixycsskm2a",
		"record": map[string]any{"$type": coll, "title": "replaced"},
	})
	if blobExists() {
		t.Fatal("blob kept after its last reference was replaced")
	}

	// A value that is not CBOR at all still fails, as before (the startup
	// and upgrade tests rely on it), and deleting an unreadable record works.
	if _, err := storedBlobCids(models.Record{Value: []byte{0xff}}); err == nil {
		t.Fatal("garbage value accepted")
	}
	if err := s.db.Client().Model(&models.Record{}).Where("did = ? AND nsid = ? AND rkey = ?", account.Did, coll, "3lrixycsskm2a").
		Update("value", oldBytes).Error; err != nil {
		t.Fatal(err)
	}
	post(s.handleDeleteRecord, "/xrpc/com.atproto.repo.deleteRecord", map[string]any{"repo": account.Did, "collection": coll, "rkey": "3lrixycsskm2a"})
}

// TestCIDv0BlobRefStillCounted: a record an older cocoon stored with a CIDv0
// blob ref (atdata accepted one from a client) keeps its reference counted,
// with the same text as before, and can still be deleted. atmos cannot
// represent a CIDv0, so blob accounting carries it as a cidutil.Key.
func TestCIDv0BlobRefStillCounted(t *testing.T) {
	s := newTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	account := s.createTestAccount(t, "v0.pds.test")
	attachStatusDID(t, s, account, account.Did, "valid")
	s.seedGenesisRepo(t, account.Did, account.SigningKey)

	const coll, rkey = "x.y.record", "3lrixycsskm2a"
	plain, err := lexdata.EncodeCBOR(map[string]any{"$type": coll, "title": "a"})
	if err != nil {
		t.Fatal(err)
	}
	if code, msg := callImportRepo(t, s, account, bytes.NewReader(importRawCAR(t, account.Did, map[string][]byte{coll + "/" + rkey: plain}))); code != 200 {
		t.Fatalf("import: %d %s", code, msg)
	}

	const v0 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
	old, err := atdata.UnmarshalJSON([]byte(`{"$type":"x.y.record","title":"a","img":{"$type":"blob","ref":{"$link":"` + v0 + `"},"mimeType":"text/plain","size":3}}`))
	if err != nil {
		t.Fatal(err)
	}
	oldBytes, err := atdata.MarshalCBOR(old)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.db.Client().Model(&models.Record{}).Where("did = ? AND nsid = ? AND rkey = ?", account.Did, coll, rkey).
		Update("value", oldBytes).Error; err != nil {
		t.Fatal(err)
	}
	refs, err := storedBlobCids(models.Record{Did: account.Did, Nsid: coll, Rkey: rkey, Value: oldBytes})
	if err != nil || len(refs) != 1 || refs[0].String() != v0 {
		t.Fatalf("refs = %v, %v; want [%s]", refs, err, v0)
	}

	// Rebuilding the public blob index counts it under the same text.
	if err := s.db.Client().Where("did = ?", account.Did).Delete(&models.PublicBlobIndex{}).Error; err != nil {
		t.Fatal(err)
	}
	if err := s.preparePublicBlobIndex(t.Context(), account.Did); err != nil {
		t.Fatalf("rebuilding public blob index: %v", err)
	}
	countRefs := func() int64 {
		var n int64
		if err := s.db.Client().Model(&models.PublicBlobRef{}).Where("did = ? AND blob_cid = ?", account.Did, v0).Count(&n).Error; err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := countRefs(); n != 1 {
		t.Fatalf("public blob refs for %s = %d, want 1", v0, n)
	}

	b, _ := json.Marshal(map[string]any{"repo": account.Did, "collection": coll, "rkey": rkey})
	e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.repo.deleteRecord", string(b), nil)
	e.Set("repo", mustRepoActor(t, s, account.Did))
	e.Set("credentialKind", credentialLegacyAccess)
	if err := s.handleDeleteRecord(e); err != nil || rec.Code != 200 {
		t.Fatalf("deleteRecord: %d %s %v", rec.Code, rec.Body.String(), err)
	}
	if n := countRefs(); n != 0 {
		t.Fatalf("public blob refs for %s after delete = %d, want 0", v0, n)
	}
}
