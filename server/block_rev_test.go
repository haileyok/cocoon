package server

import (
	"testing"

	"github.com/haileyok/cocoon/models"
)

// repoRev is the rev of the account's head.
func repoRev(t *testing.T, s *Server, did string) string {
	t.Helper()
	r, err := s.getServedRepo(t.Context(), did)
	if err != nil {
		t.Fatal(err)
	}
	return r.Rev
}

// Blocks are stored with the rev of the commit that wrote them.
func TestBlocksCarryTheirCommitsRev(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		const collection = "app.bsky.feed.post"
		seen := map[string]bool{}
		var genesis [][]byte
		if err := s.db.Client().Raw("SELECT cid FROM blocks WHERE did = ?", acct.Did).Scan(&genesis).Error; err != nil {
			t.Fatal(err)
		}
		for _, c := range genesis {
			seen[string(c)] = true
		}
		write := func(ops ...Op) {
			t.Helper()
			mustApply(t, s, acct.Did, ops...)
			var blocks []models.Block
			if err := s.db.Client().Raw("SELECT cid, rev FROM blocks WHERE did = ?", acct.Did).Scan(&blocks).Error; err != nil {
				t.Fatal(err)
			}
			rev, written := repoRev(t, s, acct.Did), 0
			for _, b := range blocks {
				if seen[string(b.Cid)] {
					continue
				}
				seen[string(b.Cid)] = true
				written++
				if b.Rev != rev {
					t.Errorf("a block written by the commit of %s has rev %s", rev, b.Rev)
				}
			}
			if written < 2+len(ops) {
				t.Errorf("the commit of %s wrote %d blocks", rev, written)
			}
		}
		write(Op{Type: OpTypeCreate, Collection: collection, Rkey: strPtr("one"), Record: rmPostRecord("1")},
			Op{Type: OpTypeCreate, Collection: collection, Rkey: strPtr("two"), Record: rmPostRecord("2")})
		write(Op{Type: OpTypeUpdate, Collection: collection, Rkey: strPtr("one"), Record: rmPostRecord("edited")})
	})
}
