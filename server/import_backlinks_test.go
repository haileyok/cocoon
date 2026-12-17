package server

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/haileyok/cocoon/internal/repomodel"
)

// createRecord deletes the account's older likes of the same post, which it
// finds by records.backlink. An import writes its records in bulk, and they
// must be found like any others.
func TestLikeReplacesImportedLikes(t *testing.T) {
	eachBackend(t, func(t *testing.T, backend string) {
		mdb, done := newSeqRunner(t, backend).open()
		defer done()
		w := newWorld(t, mdb, 1)
		defer func() { w.stopEvts() }()
		a := w.accts[0]

		// More records than one INSERT holds: 120 likes of one post, 120 of another.
		recs, data := map[string]repomodel.CID{}, repomodel.Blocks{}
		for i := range 240 {
			r := newMRecord(modelValue(likeColl, i%2, nil))
			recs[likeColl+"/"+repomodel.TID(1_700_000_000_000_000+uint64(i), 0)], data[r.cid] = r.cid, r.cbor
		}
		root, nodes := repomodel.BuildTree(recs)
		maps.Copy(data, nodes)
		head, commit, err := repomodel.SignCommit(a.did, nextRev(a.rev), root, a.priv)
		if err != nil {
			t.Fatal(err)
		}
		blocks := []repomodel.Block{{CID: head, Data: commit}}
		for _, c := range slices.Sorted(maps.Keys(data)) {
			blocks = append(blocks, repomodel.Block{CID: c, Data: data[c]})
		}
		if got := w.session(context.Background(), a, request{method: "POST", nsid: "com.atproto.repo.importRepo",
			body: repomodel.WriteCAR([]repomodel.CID{head}, blocks), mime: "application/vnd.ipld.car"}); got.code != 200 {
			t.Fatalf("import: %s", got)
		}

		if got := w.session(context.Background(), a, request{method: "POST", nsid: "com.atproto.repo.createRecord", body: map[string]any{
			"repo": a.did, "collection": likeColl, "record": lexJSON(modelValue(likeColl, 0, nil)),
		}}); got.code != 200 {
			t.Fatalf("like: %s", got)
		}
		count := func(n int) (rows int) {
			key := newMRecord(modelValue(likeColl, n, nil)).backlink(a.did).Int64
			w.rows(fmt.Sprintf("SELECT COUNT(*) FROM records WHERE did = ? AND backlink = %d", key), []any{a.did}, func(scan func(...any) error) error {
				return scan(&rows)
			})
			return rows
		}
		if liked, other := count(0), count(1); liked != 1 || other != 120 {
			t.Errorf("%d likes of the post and %d of the other one, want 1 and 120", liked, other)
		}
	})
}
