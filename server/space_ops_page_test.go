package server

import (
	"fmt"
	"math"
	"slices"
	"testing"

	"github.com/haileyok/cocoon/models"
)

// A page of a space's operations is what comes after both since and the cursor,
// whichever is later.
func TestSpaceOpsAfterSinceAndCursor(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		const uri = "at://did:plc:owner/space/app.test/self"
		revs := []string{"3kaaaaaaaaa22", "3kaaaaaaaab22", "3kaaaaaaaac22", "3kaaaaaaaad22"}
		var all []string
		for i, rev := range revs {
			for idx := range []int{3, 1, 4, 2}[i] {
				all = append(all, fmt.Sprintf("%s/%d", rev, idx))
				for _, o := range []models.SpaceRecordOplog{{Did: acct.Did, Space: uri}, {Did: acct.Did, Space: uri + "x"}, {Did: "did:plc:other", Space: uri}} {
					o.Rev, o.Idx, o.Collection, o.Rkey, o.Uri = rev, idx, "app.test.x", fmt.Sprint(idx), "at://x"
					if err := s.db.Client().Create(&o).Error; err != nil {
						t.Fatal(err)
					}
				}
			}
		}
		st := s.spaceReads(t.Context(), acct.Did)
		// Also a rev before all, between two, and after all.
		for _, since := range append([]string{"", "2222222222222", "3kaaaaaaaabzz", "3zzzzzzzzzzzz"}, revs...) {
			for _, cursor := range append([]string{"none", "2222222222222", "3kaaaaaaaabzz", "3zzzzzzzzzzzz"}, revs...) {
				for _, idx := range []int{-1, 0, 1, 3, math.MaxInt32} {
					for _, limit := range []int{1, 3, 100} {
						want := []string{}
						for _, op := range all {
							rev, i := op[:13], int(op[14]-'0')
							if (since == "" || rev > since) && (cursor == "none" || rev > cursor || rev == cursor && i > idx) && len(want) < limit {
								want = append(want, op)
							}
						}
						rows, err := st.listRepoOps(uri, limit, since, cursor, idx, cursor != "none", true)
						if err != nil {
							t.Fatal(err)
						}
						got := []string{}
						for rows.Next() {
							got = append(got, rows.String()+"/"+rows.String())
							rows.Skip(5)
						}
						rows.Close()
						if !slices.Equal(got, want) {
							t.Fatalf("since %q, cursor %s/%d, limit %d: got %v, want %v", since, cursor, idx, limit, got, want)
						}
					}
				}
			}
		}
	})
}
