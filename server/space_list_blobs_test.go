package server

import (
	"fmt"
	mrand "math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/space"
)

// Each page of a space's blobs has those that this account's records there name,
// once each and by their bytes, also for records that an older version wrote.
func TestSpaceListBlobsPages(t *testing.T) {
	eachDatabase(t, func(t *testing.T, backend string, newServer func(*testing.T) *Server) {
		s := newServer(t)
		r := mrand.New(mrand.NewPCG(7, 7))
		gdb := s.db.Client().WithContext(t.Context())
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		dids := []string{"did:plc:a", "did:plc:b"}
		spaces := []space.Ref{
			{Authority: "did:plc:a", Type: "com.example.one", Skey: "x"},
			{Authority: "did:plc:b", Type: "com.example.one", Skey: "x"},
			{Authority: "did:plc:b", Type: "com.example.one", Skey: "did:plc:a"}, // a space can be named like an account
			{Authority: "did:plc:b", Type: "com.example.one", Skey: "empty"},
		}
		var blobs []lexdata.Blob
		for i := range 40 {
			b, _ := blobRecord(t, fmt.Sprint("blob ", i))
			blobs = append(blobs, lexdata.Blob{Ref: lexdata.CIDLink(b)})
		}
		want := map[string]map[string]bool{} // of an account and a space
		at := func(did string, ref space.Ref) string { return did + " in " + ref.String() }
		write := func(i int, did string, ref space.Ref, old bool) {
			uri := ref.RecordURI(did, "com.example.post", fmt.Sprint(i))
			must(gdb.Create(&models.SpaceRecord{Uri: uri, Did: did, Space: ref.String(), Collection: "com.example.post", Rkey: fmt.Sprint(i), Value: []byte{}}).Error)
			var named []lexdata.Blob
			for range r.IntN(3) {
				named = append(named, blobs[r.IntN(len(blobs))])
			}
			if want[at(did, ref)] == nil {
				want[at(did, ref)] = map[string]bool{}
			}
			for _, b := range named {
				want[at(did, ref)][b.Ref.String()] = true
				if old {
					must(gdb.Exec("INSERT INTO space_record_blobs (did, blob_cid, record_uri) VALUES (?, ?, ?) ON CONFLICT DO NOTHING", did, b.Ref.String(), uri).Error)
				}
			}
			if !old {
				must(s.spaceStore(nil, did).setRecordBlobs(ref.String(), uri, named))
			}
		}
		check := func() {
			t.Helper()
			for _, did := range dids {
				for _, ref := range spaces {
					var all []string
					for cid := range want[at(did, ref)] {
						all = append(all, cid)
					}
					slices.Sort(all)
					for _, limit := range []int{1, 2, 7, 1000} {
						var got []string
						for cursor := ""; ; cursor = got[len(got)-1] {
							page, err := s.spaceStore(nil, did).listBlobs(ref.String(), limit, cursor)
							must(err)
							if len(page) > limit {
								t.Fatalf("%d blobs in a page of %d", len(page), limit)
							}
							got = append(got, page...)
							if len(page) < limit || len(got) > len(all) {
								break
							}
						}
						if !slices.Equal(got, all) {
							t.Errorf("%s by %d: %d blobs %v, want %d %v", at(did, ref), limit, len(got), got, len(all), all)
						}
					}
				}
			}
		}
		check()
		for i := range 200 {
			write(i, dids[r.IntN(2)], spaces[r.IntN(3)], false)
		}
		check()

		// The older version writes for a while, and also creates a link whose
		// record is gone. The next start sorts that out, as often as it happens.
		for round := range 2 {
			for i := range 50 {
				write(1000*(round+1)+i, dids[r.IntN(2)], spaces[r.IntN(3)], true)
			}
			must(gdb.Exec("INSERT INTO space_record_blobs (did, blob_cid, record_uri) VALUES (?, ?, ?)", dids[0], "gone", fmt.Sprint("nowhere", round)).Error)
			must(migrateSpaceTables(gdb, s.logger))
			check()
		}
		if backend == "sqlite" {
			if plan := sqliteQueryPlan(t, s, placeSpaceBlobsQuery); !strings.Contains(plan, "idx_space_record_blobs_unplaced") {
				t.Errorf("each start goes through all links: %s", plan)
			}
		}
	})
}
