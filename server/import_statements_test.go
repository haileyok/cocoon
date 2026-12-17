package server

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/haileyok/cocoon/internal/repomodel"
)

// An import holds SQLite's only write lock until it commits, so every other
// write on the server waits for all its statements. It ran one per block and
// one per record: seconds for a large repo, and past the 10 s busy timeout
// other accounts' writes failed.
func TestImportRepoStatementsDoNotGrowWithEachRecord(t *testing.T) {
	mdb, done := newSeqRunner(t, "sqlite").open()
	defer done()
	w := newWorld(t, mdb, 1)
	defer func() { w.stopEvts() }()
	a := w.accts[0]

	const records = 2000
	recs, data := map[string]repomodel.CID{}, repomodel.Blocks{}
	for i := range records {
		r := newMRecord(map[string]any{"$type": "app.bsky.feed.like", "n": int64(i)})
		recs[fmt.Sprintf("app.bsky.feed.like/k%05d", i)], data[r.cid] = r.cid, r.cbor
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

	mdb.faults.arm(1<<30, faultNone, nil)
	got := w.session(context.Background(), a, request{method: "POST", nsid: "com.atproto.repo.importRepo",
		body: repomodel.WriteCAR([]repomodel.CID{head}, blocks), mime: "application/vnd.ipld.car"})
	stmts, _ := mdb.faults.disarm()
	if got.code != 200 {
		t.Fatalf("import: %s", got)
	}
	if stored := w.storedBlocks(a.did); len(stored) != len(blocks) {
		t.Errorf("stored %d blocks, want %d", len(stored), len(blocks))
	}
	if len(stmts) > 100 {
		t.Errorf("importing %d records and %d blocks took %d statements, want at most 100", records, len(blocks), len(stmts))
	}
}
