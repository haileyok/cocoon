package server

// Ports the blob cases of packages/pds/tests/space/records.test.ts from
// bluesky-social/atproto d4def6e9. The October "filters listBlobs by revision"
// case is deliberately not ported: its `since` parameter was removed in
// November; the replacement case lists all current blob CIDs without it.
// Reference background-queue/processAll calls do not apply because Cocoon
// updates and collects space blob references in the write transaction.

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"sort"
	"testing"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos/cbor"
)

// spaceBlobsUpload uploads bytes as a's blob, returning the blob ref and CID.
func spaceBlobsUpload(t *testing.T, a *actor, data []byte) (map[string]any, string) {
	t.Helper()
	headers := a.auth()
	headers["Content-Type"] = "image/png"
	res := mustOK(t, a.pds.net.do(http.MethodPost, a.pds.url, "com.atproto.repo.uploadBlob", nil, data, headers))
	blob, _ := res.body["blob"].(map[string]any)
	ref, _ := blob["ref"].(map[string]any)
	blobCid, _ := ref["$link"].(string)
	if blob == nil || blobCid == "" {
		t.Fatalf("no blob cid: %s", res.raw)
	}
	return blob, blobCid
}

func spaceBlobsRecord(text string, blob map[string]any) map[string]any {
	return map[string]any{"$type": testCollection, "text": text, "image": blob}
}

func spaceBlobsGet(t *testing.T, c *spaceCredential, p *spacePDS, sp, repo, blobCid string) xres {
	t.Helper()
	return c.get(t, p, "com.atproto.space.getBlob", map[string]string{
		"space": sp, "repo": repo, "cid": blobCid,
	})
}

func spaceBlobsExists(t *testing.T, a *actor, blobCid string) bool {
	t.Helper()
	_, _, found, err := a.pds.s.readBlob(context.Background(), a.did, cidutil.KeyOf(mustCid(t, blobCid)))
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func spaceBlobsPublicGet(a *actor, blobCid string) xres {
	return a.pds.get("com.atproto.sync.getBlob", map[string]string{"did": a.did, "cid": blobCid}, nil)
}

func TestSpaceBlobs(t *testing.T) {
	n := newSpaceNet(t)
	pds1, pds2 := n.newPDS(), n.newPDS()
	alice := pds1.createActor("alice") // authority and blob uploader
	carol := pds2.createActor("carol") // member on another PDS

	t.Run("makes an uploaded blob permanent on a record and serves it to a member", func(t *testing.T) {
		sp := createSpace(t, alice, spaceOpts{members: []*actor{carol}})
		data := []byte{1, 2, 3, 4, 5}
		blob, blobCid := spaceBlobsUpload(t, alice, data)
		cred := credentialFor(t, carol, pds1, sp)

		// Upload alone leaves the blob untethered: a space read cannot obtain it
		// until a space record names it. Cocoon keeps uploaded bytes in SQLite,
		// unlike the reference's separate temporary blobstore, so this checks the
		// same permanence boundary through the public space API.
		expectErr(t, spaceBlobsPublicGet(alice, blobCid), 400, "BlobNotFound")
		expectErr(t, spaceBlobsGet(t, cred, pds1, sp, alice.did, blobCid), 400, "BlobNotFound")

		mustOK(t, doWrite(alice, sp, writeOpts{rkey: "with-blob", record: spaceBlobsRecord("has a blob", blob)}))
		if !spaceBlobsExists(t, alice, blobCid) {
			t.Fatal("blob bytes not stored")
		}
		listed := mustOK(t, cred.get(t, pds1, "com.atproto.space.listBlobs", map[string]string{
			"space": sp, "repo": alice.did,
		}))
		cids, _ := listed.body["cids"].([]any)
		if len(cids) != 1 || cids[0] != blobCid {
			t.Fatalf("%s", listed.raw)
		}
		got := spaceBlobsGet(t, cred, pds1, sp, alice.did, blobCid)
		if got.status != 200 || !bytes.Equal(got.raw, data) {
			t.Fatalf("%d %v", got.status, got.raw)
		}
		if ct := got.header.Get("Content-Type"); ct != "image/png" {
			t.Errorf("Content-Type = %q, want the type it was uploaded as", ct)
		}

		// One uploaded before its type was recorded.
		if err := pds1.s.db.Exec(context.Background(), "UPDATE blobs SET mime_type = NULL WHERE did = ? AND cid = ?", nil, alice.did, mustCid(t, blobCid).Bytes()).Error; err != nil {
			t.Fatal(err)
		}
		got = spaceBlobsGet(t, cred, pds1, sp, alice.did, blobCid)
		if ct := got.header.Get("Content-Type"); got.status != 200 || ct != "application/octet-stream" {
			t.Errorf("untyped blob: %d, Content-Type = %q", got.status, ct)
		}
	})

	t.Run("does not serve a space-only blob through public sync", func(t *testing.T) {
		sp := createSpace(t, alice, spaceOpts{})
		blob, blobCid := spaceBlobsUpload(t, alice, []byte{5, 4, 3, 2, 1})
		mustOK(t, doWrite(alice, sp, writeOpts{rkey: "private-blob", record: spaceBlobsRecord("private", blob)}))
		listed := mustOK(t, alice.pds.get("com.atproto.sync.listBlobs", map[string]string{"did": alice.did}, nil))
		cids, _ := listed.body["cids"].([]any)
		for _, c := range cids {
			if c == blobCid {
				t.Fatal("space-only blob listed by public sync")
			}
		}
		expectErr(t, spaceBlobsPublicGet(alice, blobCid), 400, "BlobNotFound")
		// An inaccurate legacy count must not make a private payload public.
		if err := pds1.s.db.Exec(context.Background(), "UPDATE blobs SET ref_count = 7 WHERE did = ? AND cid = ?", nil, alice.did, mustCid(t, blobCid).Bytes()).Error; err != nil {
			t.Fatal(err)
		}
		expectErr(t, spaceBlobsPublicGet(alice, blobCid), 400, "BlobNotFound")

		// The stale count can keep the upload after its last space reference is gone.
		mustOK(t, doDel(alice, sp, "", "private-blob"))
		expectErr(t, spaceBlobsPublicGet(alice, blobCid), 400, "BlobNotFound")
	})

	t.Run("keeps a blob shared with a public record", func(t *testing.T) {
		sp := createSpace(t, alice, spaceOpts{})
		blob, blobCid := spaceBlobsUpload(t, alice, []byte{7, 7, 7})
		mustOK(t, alice.post("com.atproto.repo.createRecord", map[string]any{
			"repo": alice.did, "collection": "app.bsky.actor.profile", "rkey": "self",
			"record": map[string]any{"$type": "app.bsky.actor.profile", "avatar": blob},
		}))
		mustOK(t, doWrite(alice, sp, writeOpts{rkey: "shared", record: spaceBlobsRecord("shared", blob)}))
		if res := spaceBlobsPublicGet(alice, blobCid); res.status != 200 {
			t.Fatalf("%d %s", res.status, res.raw)
		}

		// Conversely, an old under-count must not hide a public payload.
		if err := pds1.s.db.Exec(context.Background(), "UPDATE blobs SET ref_count = 0 WHERE did = ? AND cid = ?", nil, alice.did, mustCid(t, blobCid).Bytes()).Error; err != nil {
			t.Fatal(err)
		}
		if res := spaceBlobsPublicGet(alice, blobCid); res.status != 200 || !bytes.Equal(res.raw, []byte{7, 7, 7}) {
			t.Fatalf("public payload with stale count: %d %s", res.status, res.raw)
		}

		// Deleting the public record must not strand the space record's bytes.
		mustOK(t, alice.post("com.atproto.repo.deleteRecord", map[string]any{
			"repo": alice.did, "collection": "app.bsky.actor.profile", "rkey": "self",
		}))
		if !spaceBlobsExists(t, alice, blobCid) {
			t.Fatal("public delete stranded the space record's blob")
		}
		if res := spaceBlobsPublicGet(alice, blobCid); res.status != 400 {
			t.Fatalf("%d %s", res.status, res.raw)
		}

		// Dropping the last (space) reference leaves nothing behind.
		mustOK(t, doDel(alice, sp, "", "shared"))
		if spaceBlobsExists(t, alice, blobCid) {
			t.Fatal("blob outlived its last reference")
		}
	})

	t.Run("drops the blobs of cleared records", func(t *testing.T) {
		sp := createSpace(t, alice, spaceOpts{})
		blob, blobCid := spaceBlobsUpload(t, alice, []byte{3, 1, 3})
		mustOK(t, doWrite(alice, sp, writeOpts{rkey: "cleared-blob", record: spaceBlobsRecord("cleared", blob)}))
		if !spaceBlobsExists(t, alice, blobCid) {
			t.Fatal("referenced blob was not stored")
		}
		other := createSpace(t, alice, spaceOpts{skey: "clear-blob-shared"})
		mustOK(t, doWrite(alice, other, writeOpts{rkey: "shared-blob", record: spaceBlobsRecord("shared", blob)}))
		mustOK(t, clearRecords(alice, sp))
		if !spaceBlobsExists(t, alice, blobCid) {
			t.Fatal("clearRecords deleted a blob still referenced by another space")
		}
		mustOK(t, clearRecords(alice, other))
		if spaceBlobsExists(t, alice, blobCid) {
			t.Fatal("clearRecords left the dropped record's blob behind")
		}
	})

	t.Run("lists the blobs of a repo to a syncer without since", func(t *testing.T) {
		sp := createSpace(t, alice, spaceOpts{members: []*actor{carol}})
		first, firstCid := spaceBlobsUpload(t, alice, []byte{1})
		mustOK(t, doWrite(alice, sp, writeOpts{rkey: "first", record: spaceBlobsRecord("first", first)}))
		second, secondCid := spaceBlobsUpload(t, alice, []byte{2})
		mustOK(t, doWrite(alice, sp, writeOpts{rkey: "second", record: spaceBlobsRecord("second", second)}))
		cred := credentialFor(t, carol, pds1, sp)
		all := mustOK(t, cred.get(t, pds1, "com.atproto.space.listBlobs", map[string]string{
			"space": sp, "repo": alice.did,
		}))
		var got []string
		for _, value := range all.body["cids"].([]any) {
			cid, _ := value.(string)
			got = append(got, cid)
		}
		want := []string{firstCid, secondCid}
		sort.Strings(got)
		sort.Strings(want)
		if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("%v", got)
		}
	})

	t.Run("scopes listBlobs to one space", func(t *testing.T) {
		sp := createSpace(t, alice, spaceOpts{skey: "blobs-scoped", members: []*actor{carol}})
		other := createSpace(t, alice, spaceOpts{skey: "blobs-scoped-other", members: []*actor{carol}})
		blob, _ := spaceBlobsUpload(t, alice, []byte{9, 9, 9})
		mustOK(t, doWrite(alice, sp, writeOpts{rkey: "scoped-blob", record: spaceBlobsRecord("blob", blob)}))
		cred := credentialFor(t, carol, pds1, other)
		listed := mustOK(t, cred.get(t, pds1, "com.atproto.space.listBlobs", map[string]string{
			"space": other, "repo": alice.did,
		}))
		if cids, _ := listed.body["cids"].([]any); len(cids) != 0 {
			t.Fatalf("%s", listed.raw)
		}
	})

	t.Run("refuses a blob to a credential for another space", func(t *testing.T) {
		sp := createSpace(t, alice, spaceOpts{skey: "blob-auth", members: []*actor{carol}})
		other := createSpace(t, alice, spaceOpts{skey: "blob-auth-other", members: []*actor{carol}})
		blob, blobCid := spaceBlobsUpload(t, alice, []byte{4, 2})
		mustOK(t, doWrite(alice, sp, writeOpts{rkey: "guarded", record: spaceBlobsRecord("guarded", blob)}))
		wrong := credentialFor(t, carol, pds1, other)
		if got := spaceBlobsGet(t, wrong, pds1, sp, alice.did, blobCid); got.status < 400 {
			t.Fatalf("served with status %d", got.status)
		}
	})

	t.Run("refuses a blob that the authorized space does not reference", func(t *testing.T) {
		sp := createSpace(t, alice, spaceOpts{skey: "blob-unrelated", members: []*actor{carol}})
		other := createSpace(t, alice, spaceOpts{skey: "blob-unrelated-other", members: []*actor{carol}})
		blob, blobCid := spaceBlobsUpload(t, alice, []byte{7, 7, 7})
		mustOK(t, doWrite(alice, sp, writeOpts{rkey: "elsewhere", record: spaceBlobsRecord("elsewhere", blob)}))
		cred := credentialFor(t, carol, pds1, other)
		expectErr(t, spaceBlobsGet(t, cred, pds1, other, alice.did, blobCid), 400, "BlobNotFound")
	})

	t.Run("serves a blob the authorized space does reference", func(t *testing.T) {
		sp := createSpace(t, alice, spaceOpts{skey: "blob-referenced", members: []*actor{carol}})
		blob, blobCid := spaceBlobsUpload(t, alice, []byte{1, 2, 3})
		mustOK(t, doWrite(alice, sp, writeOpts{rkey: "referenced", record: spaceBlobsRecord("referenced", blob)}))
		cred := credentialFor(t, carol, pds1, sp)
		got := spaceBlobsGet(t, cred, pds1, sp, alice.did, blobCid)
		if got.status != 200 || !bytes.Equal(got.raw, []byte{1, 2, 3}) {
			t.Fatalf("%d %v", got.status, got.raw)
		}
	})
}

// The first record to name an upload must say what it is, as a public record
// must. After that it is permanent, and only has to exist.
func TestSpaceWriteChecksBlobTypeAndSize(t *testing.T) {
	n := newSpaceNet(t)
	pds := n.newPDS()
	alice := pds.createActor("alice")
	sp := createSpace(t, alice, spaceOpts{})
	with := func(blob map[string]any, field string, v any) map[string]any {
		out := map[string]any{}
		for k, x := range blob {
			out[k] = x
		}
		out[field] = v
		return out
	}
	batch := func(blobs ...map[string]any) xres {
		writes := make([]map[string]any, len(blobs))
		for i, b := range blobs {
			writes[i] = map[string]any{"$type": "com.atproto.space.applyWrites#create", "collection": testCollection, "value": spaceBlobsRecord("batch", b)}
		}
		return alice.post("com.atproto.space.applyWrites", map[string]any{"space": sp, "repo": alice.did, "writes": writes})
	}
	for i, method := range []struct {
		name  string
		write func(map[string]any) xres
	}{
		{"createRecord", func(b map[string]any) xres { return doWrite(alice, sp, writeOpts{record: spaceBlobsRecord("x", b)}) }},
		{"putRecord", func(b map[string]any) xres {
			return doPut(alice, sp, writeOpts{rkey: "put", record: spaceBlobsRecord("x", b)})
		}},
		{"applyWrites", func(b map[string]any) xres { return batch(b) }},
	} {
		t.Run(method.name, func(t *testing.T) {
			blob, _ := spaceBlobsUpload(t, alice, []byte{byte(i), 1, 2, 3})
			asJPEG, tooBig := with(blob, "mimeType", "image/jpeg"), with(blob, "size", 5)
			r := method.write(asJPEG)
			expectErr(t, r, 400, "InvalidMimeType")
			if want := "Referenced Mimetype does not match stored blob. Expected: image/png, Got: image/jpeg"; r.message() != want {
				t.Errorf("message %q, want %q", r.message(), want)
			}
			r = method.write(tooBig)
			expectErr(t, r, 400, "InvalidSize")
			if want := "Referenced Size does not match stored blob. Expected: 4, Got: 5"; r.message() != want {
				t.Errorf("message %q, want %q", r.message(), want)
			}
			mustOK(t, method.write(blob))
			mustOK(t, method.write(asJPEG))
			mustOK(t, method.write(tooBig))
			// Permanent for a public record too.
			mustOK(t, alice.post("com.atproto.repo.createRecord", map[string]any{
				"repo": alice.did, "collection": testCollection, "record": spaceBlobsRecord("public", tooBig),
			}))
		})
	}
	t.Run("in a batch, the first record to name it counts", func(t *testing.T) {
		blob, _ := spaceBlobsUpload(t, alice, []byte{9, 1, 2, 3})
		expectErr(t, batch(with(blob, "size", 5), blob), 400, "InvalidSize")
		mustOK(t, batch(blob, with(blob, "size", 5)))
	})
	t.Run("an upload from before its type was recorded", func(t *testing.T) {
		blob, c := spaceBlobsUpload(t, alice, []byte{9, 9, 1, 2})
		if err := pds.s.db.Client().Exec("UPDATE blobs SET mime_type = NULL, size = NULL WHERE did = ? AND cid = ?", alice.did, mustCid(t, c).Bytes()).Error; err != nil {
			t.Fatal(err)
		}
		mustOK(t, batch(with(blob, "mimeType", "image/jpeg")))
	})
	t.Run("a record that exists is reported before a missing blob", func(t *testing.T) {
		mustOK(t, doWrite(alice, sp, writeOpts{rkey: "taken"}))
		blob, _ := spaceBlobsUpload(t, alice, []byte{9, 9, 9, 1})
		absent := with(blob, "ref", map[string]any{"$link": "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy"})
		expectErr(t, doWrite(alice, sp, writeOpts{rkey: "taken", record: spaceBlobsRecord("x", absent)}), 400, "RecordAlreadyExists")
		expectErr(t, doWrite(alice, sp, writeOpts{rkey: "free", record: spaceBlobsRecord("x", absent)}), 400, "BlobNotFound")
	})
	t.Run("more blobs than fit in one query", func(t *testing.T) {
		mime, size := "image/png", int64(7)
		blobs := make([]any, maxQueryKeys+1)
		rows := make([]models.Blob, len(blobs))
		for i := range blobs {
			c := cbor.ComputeCID(cbor.CodecRaw, fmt.Appendf(nil, "blob %d", i))
			rows[i] = models.Blob{Did: alice.did, Cid: c.Bytes(), MimeType: &mime, Size: &size, Untethered: true}
			blobs[i] = map[string]any{"$type": "blob", "ref": map[string]any{"$link": c.String()}, "mimeType": mime, "size": size}
		}
		if err := pds.s.db.Client().CreateInBatches(&rows, 100).Error; err != nil {
			t.Fatal(err)
		}
		mustOK(t, doWrite(alice, sp, writeOpts{record: map[string]any{"$type": testCollection, "images": blobs}}))
		var untethered int64
		if err := pds.s.db.Client().Model(&models.Blob{}).Where("untethered").Count(&untethered).Error; err != nil {
			t.Fatal(err)
		}
		// The one upload that the refused writes above named.
		if untethered != 1 {
			t.Errorf("%d uploads are still untethered, want 1", untethered)
		}
	})
}
