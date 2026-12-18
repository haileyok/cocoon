package server

import (
	"context"
	"fmt"
	"testing"

	"github.com/haileyok/cocoon/models"
)

// A blob that very many records name isn't counted anew by each write. Its
// ref_count stays right all the same, and one that is wrong can't get the blob
// deleted: neither here nor by an older version, which deletes it at 0.
func TestManyReferencesToABlob(t *testing.T) {
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		s := newServer(t)
		s.repoman = NewRepoMan(s)
		s.evtman = s.newTestEvtman(t)
		account := s.createTestAccount(t, "many.pds.test")
		s.seedGenesisRepo(t, account.Did, account.SigningKey)
		blob, record := blobRecord(t, "often used")
		uploadTestBlob(t, s, account, "often used")
		write := func(kind OpType, rkey string) {
			t.Helper()
			op := Op{Type: kind, Collection: "app.bsky.feed.post", Rkey: &rkey}
			if kind == OpTypeCreate {
				op.Record = &record
			}
			mustApply(t, s, account.Did, op)
		}
		count := func(want int) {
			t.Helper()
			var got []int
			if err := s.db.Raw(t.Context(), "SELECT ref_count FROM blobs WHERE did = ?", nil, account.Did).Scan(&got).Error; err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0] != want {
				t.Fatalf("ref_count %v, want %d", got, want)
			}
		}
		set := func(n int) {
			t.Helper()
			if err := s.db.Exec(t.Context(), "UPDATE blobs SET ref_count = ? WHERE did = ?", nil, n, account.Did).Error; err != nil {
				t.Fatal(err)
			}
		}
		write(OpTypeCreate, "one")
		count(1)

		// All but two of the limit, which only the index knows of.
		refs := make([]models.PublicBlobRef, 0, maxCountedRefs)
		for i := range maxCountedRefs - 2 {
			refs = append(refs, models.PublicBlobRef{Did: account.Did, Nsid: "app.bsky.feed.like", Rkey: fmt.Sprint(i), BlobCid: blob.String()})
		}
		if err := s.db.Client().CreateInBatches(&refs, 500).Error; err != nil {
			t.Fatal(err)
		}
		for i, rkey := range []string{"two", "three", "four", "five"} { // the first corrects the count
			write(OpTypeCreate, rkey)
			count(maxCountedRefs + i)
		}
		for i, rkey := range []string{"two", "three", "four"} {
			write(OpTypeDelete, rkey)
			count(maxCountedRefs + 2 - i)
		}
		write(OpTypeCreate, "two")
		count(maxCountedRefs + 1)

		// A count from before the index, which may be anything.
		set(3)
		write(OpTypeDelete, "two")
		count(maxCountedRefs)
		set(3)
		write(OpTypeDelete, "five")
		count(maxCountedRefs - 1)

		if err := s.db.Exec(t.Context(), "DELETE FROM public_blob_refs WHERE did = ? AND nsid = 'app.bsky.feed.like'", nil, account.Did).Error; err != nil {
			t.Fatal(err)
		}
		write(OpTypeDelete, "one")
		var left int
		if err := s.db.Raw(t.Context(), "SELECT COUNT(*) FROM blobs WHERE did = ?", nil, account.Did).Scan(&left).Error; err != nil || left != 0 {
			t.Errorf("%d blobs left, %v", left, err)
		}
	})
}

// Whether a space has a blob depends on this account's records in this space only.
func TestBlobIsInSpace(t *testing.T) {
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		s := newServer(t)
		blob := mustCid(t, "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku").String()
		for _, r := range []struct{ did, space string }{{"did:plc:a", "one"}, {"did:plc:a", "two"}, {"did:plc:b", "two"}, {"did:plc:b", "three"}} {
			uri := r.space + "/" + r.did + "/c/r"
			if err := s.db.Client().Create(&models.SpaceRecord{Uri: uri, Did: r.did, Space: r.space, Collection: "c", Rkey: "r", Value: []byte{}}).Error; err != nil {
				t.Fatal(err)
			}
			if r.did == "did:plc:a" && r.space == "two" {
				continue // a record without the blob
			}
			if err := s.db.Client().Create(&models.SpaceRecordBlob{Did: r.did, BlobCid: blob, RecordUri: uri}).Error; err != nil {
				t.Fatal(err)
			}
		}
		for _, tc := range []struct {
			did, space, blob string
			want             bool
		}{
			{"did:plc:a", "one", blob, true},
			{"did:plc:a", "two", blob, false}, // it's in b's there, and in a's elsewhere
			{"did:plc:a", "three", blob, false},
			{"did:plc:b", "one", blob, false},
			{"did:plc:b", "two", blob, true},
			{"did:plc:b", "three", blob, true},
			{"did:plc:a", "one", "another", false},
		} {
			if got, err := s.spaceStore(nil, tc.did).isBlobInSpace(tc.space, tc.blob); err != nil || got != tc.want {
				t.Errorf("blob %s of %s in %s: %t, %v", tc.blob, tc.did, tc.space, got, err)
			}
		}
		for did, want := range map[string]bool{"did:plc:a": true, "did:plc:b": true, "did:plc:c": false} {
			if got, err := blobInSpaces(s.db.Client(), did, blob); err != nil || got != want {
				t.Errorf("%s has the blob in spaces: %t, %v", did, got, err)
			}
		}
	})
}

// The index of an older version goes when the one that replaces it is there, each
// time that version was started in between.
func TestSpaceBlobIndexReplaced(t *testing.T) {
	eachDatabase(t, func(t *testing.T, _ string, newServer func(*testing.T) *Server) {
		s := newServer(t)
		gdb := s.db.Client().WithContext(context.Background())
		has := func(name string) bool { return gdb.Migrator().HasIndex(&models.SpaceRecordBlob{}, name) }
		const old, replaced = "idx_space_record_blobs_did", "idx_space_record_blobs_did_cid"
		for i, setup := range []string{"SELECT 1", "CREATE INDEX " + old + " ON space_record_blobs (did)", "DROP INDEX " + replaced + "; CREATE INDEX " + old + " ON space_record_blobs (did)"} {
			if err := gdb.Exec(setup).Error; err != nil {
				t.Fatal(err)
			}
			if err := migrateSpaceTables(gdb, s.logger); err != nil {
				t.Fatal(err)
			}
			if has(old) || !has(replaced) {
				t.Errorf("start %d: the old index %t, the new one %t", i, has(old), has(replaced))
			}
		}
	})
}
