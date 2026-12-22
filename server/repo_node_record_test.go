package server

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/internal/repomodel"
	"github.com/haileyok/cocoon/recording_blockstore"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	"github.com/jcalabro/atmos/cbor"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/jcalabro/atmos/mst"
)

// An imported record can have the same bytes as a node of the repo's tree, and so
// the same block. Deleting the record must leave the block to the tree.
func TestDeleteRecordThatIsATreeNode(t *testing.T) {
	s, _ := newApplyWritesServer(t)
	acct := s.createTestAccount(t, "node.pds.test")
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)

	const posts = "app.bsky.feed.post"
	// Three levels of nodes: the root with a key z, below it a node with m, below
	// that one with the posts. Neither of the two depends on keys after z.
	find := func(coll, prefix string, height, n int) (paths []string) {
		for i := 0; len(paths) < n; i++ {
			if path := fmt.Sprintf("%s/%s%d", coll, prefix, i); repomodel.KeyHeight(path) == height {
				paths = append(paths, path)
			}
		}
		return paths
	}
	paths := slices.Concat(find(posts, "k", 0, 5), find(posts, "m", 1, 1), find(posts, "z", 2, 1))
	bs := recording_blockstore.New(mst.NewMemBlockStore())
	tree := mst.NewTree(bs)
	put := func(path string, data []byte) cbor.CID {
		c := cbor.ComputeCID(cbor.CodecDagCBOR, data)
		if err := errors.Join(bs.PutBlock(c, data), tree.Insert(path, c)); err != nil {
			t.Fatal(err)
		}
		return c
	}
	for _, path := range paths {
		var data bytes.Buffer
		if err := rmPostRecord(path).MarshalCBOR(&data); err != nil {
			t.Fatal(err)
		}
		put(path, data.Bytes())
	}
	root, err := tree.WriteBlocks(bs)
	if err != nil {
		t.Fatal(err)
	}
	var nodes []cbor.CID
	if err := repocore.WalkNodes(bs, root, func(c cbor.CID) { nodes = append(nodes, c) }, nil); err != nil || len(nodes) != 3 {
		t.Fatalf("want three nodes, not %d: %v", len(nodes), err)
	}
	node, err := bs.GetBlock(nodes[2])
	if err != nil {
		t.Fatal(err)
	}
	record := find("com.example.node", "n", 0, 1)[0]
	shared := put(record, node)
	key, err := atcrypto.ParsePrivateK256(acct.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	commit, data, err := repocore.CommitTree(bs, tree, acct.Did, "3kaaaaaaaaa22", key)
	if err != nil {
		t.Fatal(err)
	}
	car, err := repocore.CommitCAR(bs, commit, data, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if code, body := callImportRepo(t, s, acct, bytes.NewReader(car)); code != 200 {
		t.Fatalf("import: %d %s", code, body)
	}

	rkey := func(path string) *string {
		_, key, _ := strings.Cut(path, "/")
		return &key
	}
	mustApply(t, s, acct.Did, Op{Type: OpTypeDelete, Collection: "com.example.node", Rkey: rkey(record)})
	if _, err := sqlite_blockstore.NewReadOnly(t.Context(), acct.Did, s.db).GetBlock(shared); err != nil {
		t.Errorf("deleting the record deleted the tree's node with five posts: %v", err)
	}
	// What a user sees: the server, as after a restart, can write to the repo.
	s.repoman = NewRepoMan(s)
	if _, err := s.repoman.applyWrites(t.Context(), mustRepoActor(t, s, acct.Did).Repo, []Op{{Type: OpTypeDelete, Collection: posts, Rkey: rkey(paths[0])}}, nil, nil); err != nil {
		t.Errorf("the next write after a restart fails: %v", err)
	}
}
