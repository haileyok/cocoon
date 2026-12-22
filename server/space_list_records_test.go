package server

import (
	"fmt"
	mrand "math/rand/v2"
	"slices"
	"testing"

	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/space"
)

// The pages of one collection have its records and no others, by the bytes of
// their URIs from the last, whatever the other collections are called and
// wherever the cursor is.
func TestSpaceListRecordsOfACollection(t *testing.T) {
	eachDatabase(t, func(t *testing.T, backend string, newServer func(*testing.T) *Server) {
		s := newServer(t)
		if backend == "postgres" {
			// As in a database with an English locale.
			if err := s.db.Client().Exec(`ALTER TABLE space_records ALTER COLUMN uri TYPE text COLLATE "en-x-icu"`).Error; err != nil {
				t.Fatal(err)
			}
		}
		r := mrand.New(mrand.NewPCG(7, 7))
		dids := []string{"did:plc:a", "did:plc:ab"}
		spaces := []space.Ref{{Authority: "did:plc:a", Type: "com.example.one", Skey: "x"}, {Authority: "did:plc:a", Type: "com.example.one", Skey: "xx"}}
		collections := []string{"com.example.post", "com.example.postgate", "com.example.pos", "com.example.Post", "com.example.post-x", "com.example.post.more", "com.example.a", "com.example.z"}
		var all []models.SpaceRecord
		var cursors []string
		for i := range 400 {
			did, ref, coll := dids[r.IntN(2)], spaces[r.IntN(2)], collections[r.IntN(len(collections)-1)] // none in the last
			rkey := fmt.Sprint([]string{"", "A", "a", "-", "_", "~", "."}[r.IntN(7)], i)
			rec := models.SpaceRecord{Uri: ref.RecordURI(did, coll, rkey), Did: did, Space: ref.String(), Collection: coll, Rkey: rkey, Value: []byte{1}}
			if err := s.db.Client().Create(&rec).Error; err != nil {
				t.Fatal(err)
			}
			all = append(all, rec)
			if i%40 == 0 {
				cursors = append(cursors, rec.Uri)
			}
		}
		cursors = append(cursors, "", "at:", "z", spaces[0].RecordURI(dids[0], "com.example.post", ""), spaces[0].RecordURI(dids[0], "com.example.post", "~~"))
		for _, did := range dids {
			for _, ref := range spaces {
				for _, coll := range append(collections, "") {
					var in []string
					for _, rec := range all {
						if rec.Did == did && rec.Space == ref.String() && (coll == "" || rec.Collection == coll) {
							in = append(in, rec.Uri)
						}
					}
					slices.Sort(in)
					slices.Reverse(in)
					for _, from := range cursors {
						for _, limit := range []int{3, 1000} {
							want := slices.Clone(in)
							if from != "" {
								want = slices.DeleteFunc(want, func(uri string) bool { return uri >= from })
							}
							var got []string
							for cursor := from; ; cursor = got[len(got)-1] {
								rows, err := s.spaceStore(nil, did).listRecords(ref.String(), limit, cursor, coll, r.IntN(2) == 0)
								if err != nil {
									t.Fatal(err)
								}
								n := 0
								for ; rows.Next(); n++ {
									got = append(got, rows.String())
									rows.Skip(4)
								}
								rows.Close()
								if n < limit || len(got) > len(want) {
									break
								}
							}
							if !slices.Equal(got, want) {
								t.Errorf("%s of %s in %s from %q by %d: %d records %q, want %d %q", coll, did, ref, from, limit, len(got), got, len(want), want)
							}
						}
					}
				}
			}
		}
	})
}
