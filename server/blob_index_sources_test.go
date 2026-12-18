package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos/cbor"
)

// checkBlobIndex compares public_blob_refs, for each record of did, with the
// blobs in the record's value. A write takes a record's old blobs from there.
func checkBlobIndex(t *testing.T, s *Server, did string) {
	t.Helper()
	var records []models.Record
	var refs []models.PublicBlobRef
	var index models.PublicBlobIndex
	for _, dest := range []any{&records, &refs, &index} {
		if err := s.db.Client().Where("did = ?", did).Find(dest).Error; err != nil {
			t.Fatal(err)
		}
	}
	if !index.Complete {
		t.Fatal("the index is not complete")
	}
	got, want := map[string][]cidutil.Key{}, map[string][]cidutil.Key{}
	for _, r := range refs {
		c, err := cidutil.DecodeKey(r.BlobCid)
		if err != nil {
			t.Fatalf("blob %q: %v", r.BlobCid, err)
		}
		got[r.Nsid+"/"+r.Rkey] = append(got[r.Nsid+"/"+r.Rkey], c)
	}
	for _, r := range records {
		cids, err := storedBlobCids(r)
		if err != nil {
			t.Fatal(err)
		}
		if len(cids) > 0 {
			want[r.Nsid+"/"+r.Rkey] = cids
		}
	}
	byText := func(a, b cidutil.Key) int { return slices.Compare(a.Bytes(), b.Bytes()) }
	for _, m := range []map[string][]cidutil.Key{got, want} {
		for _, cids := range m {
			slices.SortFunc(cids, byText)
		}
	}
	if !maps.EqualFunc(got, want, slices.Equal) {
		t.Fatalf("public_blob_refs is %v, the records name %v", got, want)
	}
}

// However a record came to be stored, the index has exactly its blobs, and
// the record's next write lets go of them.
func TestBlobIndexOfRecordsFromElsewhere(t *testing.T) {
	const coll, rkey = "app.bsky.feed.post", "3lrixycsskm2a"
	const v0 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
	image := func(ref any) map[string]any {
		return map[string]any{"image": map[string]any{"$type": "blob", "ref": ref, "mimeType": "text/plain", "size": int64(4)}}
	}
	encode := func(t *testing.T, v map[string]any) []byte {
		t.Helper()
		b, err := lexdata.EncodeCBOR(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	c := cbor.ComputeCID(cbor.CodecRaw, []byte("blob"))
	link := lexdata.CIDLink(c)
	once := map[string]any{"images": []any{image(link)}}

	for _, tc := range []struct {
		name  string
		value func(t *testing.T) []byte
		// stored puts the value in the table as an older version did, and has
		// the index rebuilt. Otherwise the record is imported.
		stored bool
		legacy bool // the current reader refuses the value
		freed  bool // the blob is one that can be stored
	}{
		{"imported", func(t *testing.T) []byte { return encode(t, map[string]any{"$type": coll, "embed": once}) }, false, false, true},
		{"imported, one blob named twice", func(t *testing.T) []byte {
			return encode(t, map[string]any{"$type": coll, "embed": map[string]any{"images": []any{image(link), image(link)}}})
		}, false, false, true},
		{"backfilled", func(t *testing.T) []byte { return encode(t, map[string]any{"$type": coll, "embed": once}) }, true, false, true},
		{"backfilled, one blob named twice", func(t *testing.T) []byte {
			return encode(t, map[string]any{"$type": coll, "embed": map[string]any{"images": []any{image(link), image(link)}}})
		}, true, false, true},
		{"backfilled, keys out of order", func(t *testing.T) []byte {
			// Two maps of one entry each, put together the wrong way round.
			typ, embed := encode(t, map[string]any{"$type": coll}), encode(t, map[string]any{"embed": once})
			return slices.Concat([]byte{0xa2}, embed[1:], typ[1:])
		}, true, true, true},
		{"backfilled, a CIDv0", func(t *testing.T) []byte {
			raw := encode(t, map[string]any{"$type": coll, "embed": once})
			key, err := cidutil.DecodeKey(v0)
			if err != nil {
				t.Fatal(err)
			}
			// A link is a byte string of 37 bytes: 0 and the CID. A CIDv0 is
			// two bytes shorter.
			old := slices.Concat([]byte{0xd8, 42, 0x58, 37, 0}, c.Bytes())
			return bytes.Replace(raw, old, slices.Concat([]byte{0xd8, 42, 0x58, 35, 0}, key.Bytes()), 1)
		}, true, true, false},
	} {
		plain := MarshalableMap{"$type": coll, "text": "no blob", "createdAt": "2026-01-01T00:00:00Z"}
		update := Op{Type: OpTypeUpdate, Collection: coll, Rkey: strPtr(rkey), Record: &plain}
		del := Op{Type: OpTypeDelete, Collection: coll, Rkey: strPtr(rkey)}
		create := Op{Type: OpTypeCreate, Collection: coll, Rkey: strPtr(rkey), Record: &plain}
		for op, writes := range map[string][]Op{"updated": {update}, "deleted": {del}, "deleted and created": {del, create}} {
			t.Run(tc.name+", "+op, func(t *testing.T) {
				eachBackend(t, func(t *testing.T, backend string) {
					defer fatalFailure(t)
					mdb, done := newSeqRunner(t, backend).open()
					defer done()
					w := newWorld(t, mdb, 1)
					defer func() { w.stopEvts() }()
					s, did := w.s, w.accts[0].did
					uploadTestBlob(t, s, &testAccount{Did: did}, "blob")

					value := tc.value(t)
					if _, err := getBlobCidsFromCbor(value); (err != nil) != tc.legacy {
						t.Fatalf("the current reader says %v", err)
					}
					imported := value
					if tc.stored {
						imported = encode(t, map[string]any{"$type": coll, "text": "before"})
					}
					if got := w.session(context.Background(), w.accts[0], request{method: "POST", nsid: "com.atproto.repo.importRepo",
						body: importRawCAR(t, did, map[string][]byte{coll + "/" + rkey: imported}), mime: "application/vnd.ipld.car"}); got.code != 200 {
						t.Fatalf("import: %s", got)
					}
					if tc.stored {
						if err := s.db.Client().Model(&models.Record{}).Where("did = ?", did).Update("value", value).Error; err != nil {
							t.Fatal(err)
						}
						if err := s.db.Client().Where("did = ?", did).Delete(&models.PublicBlobIndex{}).Error; err != nil {
							t.Fatal(err)
						}
						if err := s.preparePublicBlobIndex(t.Context(), did); err != nil {
							t.Fatal(err)
						}
					}
					checkBlobIndex(t, s, did)
					var refs int64
					if err := s.db.Client().Model(&models.PublicBlobRef{}).Where("did = ?", did).Count(&refs).Error; err != nil || refs != 1 {
						t.Fatalf("%d blobs indexed, want 1: %v", refs, err)
					}

					mustApply(t, s, did, writes...)
					checkBlobIndex(t, s, did)
					if err := s.db.Client().Model(&models.PublicBlobRef{}).Where("did = ?", did).Count(&refs).Error; err != nil || refs != 0 {
						t.Fatalf("%d blobs indexed after the write, want none: %v", refs, err)
					}
					var blobs int64
					if err := s.db.Client().Model(&models.Blob{}).Where("did = ?", did).Count(&blobs).Error; err != nil {
						t.Fatal(err)
					}
					if tc.freed && blobs != 0 {
						t.Error("the blob outlived the last record that named it")
					}
				})
			})
		}
	}
}

// A write to an account whose index is still being built goes by the old
// record's value, since the index may not have come to it, and frees nothing.
// Once the index is complete it goes by that.
func TestWriteWithIncompleteBlobIndex(t *testing.T) {
	const coll = "app.bsky.feed.post"
	eachBackend(t, func(t *testing.T, backend string) {
		defer fatalFailure(t)
		mdb, done := newSeqRunner(t, backend).open()
		defer done()
		w := newWorld(t, mdb, 1)
		defer func() { w.stopEvts() }()
		s, did := w.s, w.accts[0].did

		withBlob := func(text string) []byte {
			uploadTestBlob(t, s, &testAccount{Did: did}, text)
			_, record := blobRecord(t, text)
			b, err := lexdata.EncodeCBOR(record)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		plain, err := lexdata.EncodeCBOR(map[string]any{"$type": coll, "text": "no blob"})
		if err != nil {
			t.Fatal(err)
		}
		// The index is built in the order of the keys, so far in one step.
		records := map[string][]byte{coll + "/a-first": withBlob("first"), coll + "/z-last": withBlob("last")}
		for i := range publicBlobBackfillBatch {
			records[fmt.Sprintf("%s/m-%04d", coll, i)] = plain
		}
		if got := w.session(context.Background(), w.accts[0], request{method: "POST", nsid: "com.atproto.repo.importRepo",
			body: importRawCAR(t, did, records), mime: "application/vnd.ipld.car"}); got.code != 200 {
			t.Fatalf("import: %s", got)
		}
		checkBlobIndex(t, s, did)
		for _, model := range []any{&models.PublicBlobRef{}, &models.PublicBlobIndex{}} {
			if err := s.db.Client().Where("did = ?", did).Delete(model).Error; err != nil {
				t.Fatal(err)
			}
		}

		// refs is the blob's reference count, -1 if it is gone.
		refs := func(text string) int {
			var counts []int
			if err := s.db.Client().Model(&models.Blob{}).Where("did = ? AND cid = ?", did, cbor.ComputeCID(cbor.CodecRaw, []byte(text)).Bytes()).Pluck("ref_count", &counts).Error; err != nil {
				t.Fatal(err)
			}
			if len(counts) == 0 {
				return -1
			}
			return counts[0]
		}
		update := func(rkey string) Op {
			return Op{Type: OpTypeUpdate, Collection: coll, Rkey: strPtr(rkey), Record: &MarshalableMap{"$type": coll, "text": "now without", "createdAt": "2026-01-01T00:00:00Z"}}
		}
		for _, step := range []struct {
			rkey        string
			complete    bool
			first, last int
		}{
			{"z-last", false, 1, 0},
			{"a-first", true, -1, 0},
		} {
			mustApply(t, s, did, update(step.rkey))
			var index models.PublicBlobIndex
			var repo models.Repo
			if err := s.db.Client().Where("did = ?", did).Take(&index).Error; err != nil {
				t.Fatal(err)
			}
			if err := s.db.Client().Where("did = ?", did).Take(&repo).Error; err != nil {
				t.Fatal(err)
			}
			if index.Complete != step.complete || index.Rev != repo.Rev {
				t.Errorf("after the write to %s the index is at %s (complete=%t), the repo at %s", step.rkey, index.Rev, index.Complete, repo.Rev)
			}
			if first, last := refs("first"), refs("last"); first != step.first || last != step.last {
				t.Errorf("after the write to %s the blobs have %d and %d references, want %d and %d", step.rkey, first, last, step.first, step.last)
			}
		}
		checkBlobIndex(t, s, did)
	})
}

// A key that is used again keeps nothing of the record that was there. A new record
// doesn't look for blobs of an old one, so the deletion must have removed them.
func TestBlobIndexOfAKeyUsedAgain(t *testing.T) {
	const coll, key = "app.bsky.feed.post", "again"
	op := func(typ OpType, rec MarshalableMap) Op {
		o := Op{Type: typ, Collection: coll, Rkey: new(key)}
		if rec != nil {
			o.Record = &rec
		}
		return o
	}
	first, withFirst := blobRecord(t, "first")
	second, withSecond := blobRecord(t, "second")
	plain := MarshalableMap{"$type": coll, "text": "x", "createdAt": "2024-01-01T00:00:00Z"}
	create, update, remove := OpTypeCreate, OpTypeUpdate, op(OpTypeDelete, nil)
	with := func(ops ...Op) [][]Op { return [][]Op{ops} }

	for _, tc := range []struct {
		name  string
		did   [][]Op // one commit each, after one that creates the record with the first blob
		index string // what the index has for the key at last
	}{
		{"without a blob", [][]Op{{remove}, {op(create, plain)}}, ""},
		{"with another blob", [][]Op{{remove}, {op(create, withSecond)}}, second.String()},
		{"with the same blob", [][]Op{{remove}, {op(create, withFirst)}}, first.String()},
		{"in one commit", with(remove, op(create, plain)), ""},
		{"twice in one commit", with(remove, op(create, withSecond), remove, op(create, plain)), ""},
		{"and changed in one commit", with(remove, op(create, plain), op(update, withSecond)), second.String()},
		{"changed only", with(op(update, plain)), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t)
			s.evtman, s.repoman = s.newTestEvtman(t), NewRepoMan(s)
			acct := s.createTestAccount(t, "alice.pds.test")
			s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
			uploadTestBlob(t, s, acct, "first")
			mustApply(t, s, acct.Did, op(create, withFirst))
			uploadTestBlob(t, s, acct, "second")
			for _, ops := range tc.did {
				if ops[0].Type == create && tc.index == first.String() {
					uploadTestBlob(t, s, acct, "first") // it went with the record
				}
				mustApply(t, s, acct.Did, ops...)
				checkBlobIndex(t, s, acct.Did)
			}
			var refs []string
			if err := s.db.Client().Raw("SELECT blob_cid FROM public_blob_refs WHERE did = ? AND rkey = ?", acct.Did, key).Scan(&refs).Error; err != nil {
				t.Fatal(err)
			}
			if got := strings.Join(refs, " "); got != tc.index {
				t.Errorf("the index has %q for the key, want %q", got, tc.index)
			}
			var held int64
			if err := s.db.Client().Raw("SELECT COALESCE(SUM(ref_count), 0) FROM blobs WHERE did = ? AND cid = ?", acct.Did, first.Bytes()).Scan(&held).Error; err != nil {
				t.Fatal(err)
			}
			if want := int64(len(refs)); tc.index != second.String() && held != want || tc.index == second.String() && held != 0 {
				t.Errorf("the first blob has %d links", held)
			}
		})
	}
}

// If the table has a record that the tree doesn't, a create at its key replaces it, with
// its blobs, whether or not the index is finished.
func TestCreateOverALeftoverRecord(t *testing.T) {
	for _, complete := range []bool{true, false} {
		t.Run(fmt.Sprintf("complete %t", complete), func(t *testing.T) {
			s, did := newApplyWritesServer(t)
			mustApply(t, s, did, recentPostAt("one"))
			c, rec := blobRecord(t, "old")
			insertTestRecord(t, s, did, "app.bsky.feed.post", "left", map[string]any(rec))
			if err := errors.Join(
				s.db.Exec(t.Context(), "INSERT INTO public_blob_refs (did, nsid, rkey, blob_cid, rev) VALUES (?, 'app.bsky.feed.post', 'left', ?, '')", nil, did, c.String()).Error,
				s.db.Exec(t.Context(), "UPDATE public_blob_indices SET complete = ? WHERE did = ?", nil, complete, did).Error); err != nil {
				t.Fatal(err)
			}
			mustApply(t, s, did, recentPostAt("left"))
			checkBlobIndex(t, s, did)
			if n := countRows(t, s, "SELECT COUNT(*) FROM public_blob_refs"); n != 0 {
				t.Errorf("%d blobs are left in the index", n)
			}
		})
	}
}

func recentPostAt(key string) Op {
	rec := postRecord("x")
	return Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: &key, Record: &rec}
}
