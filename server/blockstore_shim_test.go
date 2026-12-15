package server

import (
	"context"
	"testing"

	"github.com/haileyok/cocoon/internal/ipfscompat"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	blocks "github.com/ipfs/go-block-format"
	"github.com/ipfs/go-cid"
	"github.com/jcalabro/atmos/cbor"
)

// ipfsBlockstore gives tests written against go-cid the Get/Put calls they
// used, on top of the atmos-native store. Get looks rows up by their exact
// CID bytes.
type ipfsBlockstore struct {
	*sqlite_blockstore.SqliteBlockstore
}

func (s *Server) testBlockstore(did string) ipfsBlockstore {
	return ipfsBlockstore{s.getBlockstore(context.Background(), did)}
}

func (b ipfsBlockstore) Get(_ context.Context, c cid.Cid) (blocks.Block, error) {
	data, err := b.GetRaw(c.Bytes())
	if err != nil {
		return nil, err
	}
	return blocks.NewBlockWithCid(data, c)
}

func (b ipfsBlockstore) Put(_ context.Context, blk blocks.Block) error {
	c, err := ipfscompat.FromIPFS(blk.Cid())
	if err != nil {
		return err
	}
	return b.PutBlock(c, blk.RawData())
}

func toAtmos(t testing.TB, c cid.Cid) cbor.CID {
	t.Helper()
	a, err := ipfscompat.FromIPFS(c)
	if err != nil {
		t.Fatalf("convert %s: %v", c, err)
	}
	return a
}

// openTestRepo opens the repo at root (a go-cid head) from the database.
func (s *Server) openTestRepo(t testing.TB, did string, root cid.Cid) (*openedRepo, error) {
	t.Helper()
	return openRepo(s.getBlockstore(context.Background(), did), toAtmos(t, root), did)
}

// treeLeaves returns every key and value in r's tree as go-cid values.
func treeLeaves(t testing.TB, r *openedRepo) map[string]cid.Cid {
	t.Helper()
	leaves := map[string]cid.Cid{}
	if err := r.tree.Walk(func(key string, val cbor.CID) error {
		leaves[key] = ipfscompat.ToIPFS(val)
		return nil
	}); err != nil {
		t.Fatalf("walk mst: %v", err)
	}
	return leaves
}
