package inspect

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	imst "github.com/bluesky-social/indigo/atproto/repo/mst"
	blocks "github.com/ipfs/go-block-format"
	"github.com/ipfs/go-cid"
	blockstore "github.com/ipfs/go-ipfs-blockstore"

	acbor "github.com/jcalabro/atmos/cbor"
	amst "github.com/jcalabro/atmos/mst"
	arepo "github.com/jcalabro/atmos/repo"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"

	"github.com/haileyok/cocoon/compat/atmoscompat/legacyrepo"
	"github.com/haileyok/cocoon/internal/recentblocks"
	"github.com/haileyok/cocoon/models"
)

// headRepo is one repo written into the fixture: its blocks, records rows
// and the commit at repos.root.
type headRepo struct {
	did     string
	commit  arepo.Commit
	blocks  map[acbor.CID][]byte
	records map[string]acbor.CID // collection/rkey -> record CID
	tree    *amst.Tree

	recent int // so many blocks and the commit are in a row of recent_blocks
	cutOff int // bytes that this row has lost
}

func buildHeadRepo(t *testing.T, did string, n int) *headRepo {
	t.Helper()
	store := amst.NewMemBlockStore()
	tree := amst.NewTree(store)
	r := &headRepo{did: did, blocks: map[acbor.CID][]byte{}, records: map[string]acbor.CID{}, tree: tree}
	for i := range n {
		rec := []byte(fmt.Sprintf("record %s %d", did, i))
		c := acbor.ComputeCID(acbor.CodecRaw, rec)
		key := fmt.Sprintf("app.bsky.feed.post/3k%011d", i)
		if err := tree.Insert(key, c); err != nil {
			t.Fatal(err)
		}
		r.records[key] = c
		r.blocks[c] = rec
	}
	root, err := tree.WriteBlocks(store)
	if err != nil {
		t.Fatal(err)
	}
	for c, b := range store.All() {
		r.blocks[c] = b
	}
	r.commit = arepo.Commit{DID: did, Version: 3, Data: root, Rev: "3kaaaaaaaaa22", Sig: []byte{1, 2, 3}}
	return r
}

func writeHeadFixture(t *testing.T, repos ...*headRepo) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cocoon.db")
	gdb, err := gorm.Open(sqlite.Open(path), &gorm.Config{Logger: gormlogger.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if err := gdb.AutoMigrate(&models.Repo{}, &models.Block{}, &models.Record{}); err != nil {
		t.Fatal(err)
	}
	for i, r := range repos {
		cb, err := r.commit.EncodeCBOR()
		if err != nil {
			t.Fatal(err)
		}
		cc := acbor.ComputeCID(acbor.CodecDagCBOR, cb)
		r.blocks[cc] = cb
		if err := gdb.Create(&models.Repo{Did: r.did, Email: fmt.Sprintf("%d@x", i), Root: cc.Bytes()}).Error; err != nil {
			t.Fatal(err)
		}
		var recent []recentblocks.Entry
		for c, b := range r.blocks {
			if c != cc && len(recent) < r.recent {
				recent = append(recent, recentblocks.Entry{Kind: recentblocks.Node, Rev: r.commit.Rev, CID: c, Data: b})
				continue
			} else if c == cc && r.recent > 0 {
				continue
			}
			if err := gdb.Create(&models.Block{Did: r.did, Cid: c.Bytes(), Rev: "r", Value: b}).Error; err != nil {
				t.Fatal(err)
			}
		}
		if r.recent > 0 {
			data, err := recentblocks.Encode(recentblocks.Row{Entries: append(recent, recentblocks.Entry{Kind: recentblocks.Commit, Rev: r.commit.Rev, CID: cc, Data: cb})}, 0)
			if err != nil {
				t.Fatal(err)
			}
			if err := errors.Join(gdb.AutoMigrate(&models.RecentBlocks{}), gdb.Create(&models.RecentBlocks{Did: r.did, Root: cc.Bytes(), Data: data[:len(data)-r.cutOff]}).Error); err != nil {
				t.Fatal(err)
			}
		}
		for key, c := range r.records {
			var nsid, rkey string
			for j := range key {
				if key[j] == '/' {
					nsid, rkey = key[:j], key[j+1:]
					break
				}
			}
			if err := gdb.Create(&models.Record{Did: r.did, Nsid: nsid, Rkey: rkey, Cid: c.String(), Value: []byte{0xa0}}).Error; err != nil {
				t.Fatal(err)
			}
		}
	}
	sqlDB, _ := gdb.DB()
	_ = sqlDB.Close()
	return path
}

// Blocks in recent_blocks count as the repo's, and are checked as those in blocks are.
func TestRepoHeadsWithRecentBlocks(t *testing.T) {
	good := buildHeadRepo(t, "did:plc:good", 300)
	good.recent = 20
	damaged := buildHeadRepo(t, "did:plc:damaged", 300)
	damaged.recent, damaged.cutOff = 20, 1
	path := writeHeadFixture(t, good, damaged)
	db, err := Open(SQLite, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	r, err := Run(context.Background(), db, SQLite)
	if err != nil {
		t.Fatal(err)
	}
	for key, flagged := range map[string]int{KeyHeadMSTAtmosLoad: 0, KeyHeadCommitDiffers: 1, KeyHeadMSTDiffers: 0, KeyHeadRecordsDiffer: 0, KeyBlockHashMismatch: 1} {
		c := r.Categories[key]
		if c.Flagged != flagged {
			t.Errorf("%s: %+v, want %d flagged", key, c, flagged)
		}
		if key == KeyBlockHashMismatch && c.Scanned != len(good.blocks)+len(damaged.blocks)-damaged.recent-1 {
			t.Errorf("checked %d blocks", c.Scanned)
		}
	}
}

func TestRepoHeads(t *testing.T) {
	good := buildHeadRepo(t, "did:plc:good", 300)

	drift := buildHeadRepo(t, "did:plc:drift", 50)
	drift.records["app.bsky.feed.post/3zzzzzzzzzz22"] = acbor.ComputeCID(acbor.CodecRaw, []byte("ghost"))

	v2 := buildHeadRepo(t, "did:plc:vtwo", 10)
	v2.commit.Version = 2
	v2.commit.Sig = nil

	// Drop an interior MST node: neither library can load the tree.
	broken := buildHeadRepo(t, "did:plc:broken", 300)
	rootData := broken.blocks[broken.commit.Data]
	nd, err := amst.DecodeNodeData(rootData)
	if err != nil {
		t.Fatal(err)
	}
	var child acbor.CID
	if nd.Left.HasVal() {
		child = nd.Left.Val()
	} else {
		for _, e := range nd.Entries {
			if e.Right.HasVal() {
				child = e.Right.Val()
				break
			}
		}
	}
	if !child.Defined() {
		t.Fatal("fixture tree has no interior child")
	}
	delete(broken.blocks, child)

	path := writeHeadFixture(t, good, drift, v2, broken)
	db, err := Open(SQLite, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	r, err := Run(context.Background(), db, SQLite)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct{ scanned, flagged int }{
		KeyHeadCommitDiffers:   {4, 0},
		KeyHeadCommitStructure: {4, 1}, // vtwo
		KeyHeadMSTAtmosLoad:    {4, 1}, // broken
		KeyHeadMSTDiffers:      {4, 0}, // broken fails in both
		KeyHeadRecordsDiffer:   {3, 1}, // drift; broken is not compared
		// broken: a missing node is not something the repair can fix.
		KeyHeadRepairImpossible:    {4, 1},
		KeyHeadRepairUntrimmedRoot: {4, 0},
	}
	for k, w := range want {
		c := r.Categories[k]
		if c.Scanned != w.scanned || c.Flagged != w.flagged {
			t.Errorf("%s: scanned %d flagged %d, want %d/%d (samples %q)", k, c.Scanned, c.Flagged, w.scanned, w.flagged, c.Samples)
		}
	}
}

// buildIndigoHeadRepo builds a head with indigo's MST, which writes trees
// atmos refuses. build mutates the tree; leaves lists the keys it ends with.
func buildIndigoHeadRepo(t *testing.T, did string, build func(tr *imst.Tree, put func(key string))) *headRepo {
	t.Helper()
	ctx := context.Background()
	tr := imst.NewEmptyTree()
	r := &headRepo{did: did, blocks: map[acbor.CID][]byte{}, records: map[string]acbor.CID{}}
	build(&tr, func(key string) {
		rec := []byte("record " + key)
		c := acbor.ComputeCID(acbor.CodecRaw, rec)
		r.blocks[c] = rec
		r.records[key] = c
		if _, err := tr.Insert([]byte(key), cid.MustParse(c.String())); err != nil {
			t.Fatal(err)
		}
	})
	bs := &captureStore{Blockstore: legacyrepo.NewStore(), got: map[cid.Cid][]byte{}}
	root, err := tr.WriteDiffBlocks(ctx, bs)
	if err != nil {
		t.Fatal(err)
	}
	for c, b := range bs.got {
		r.blocks[mustAtmos(t, c)] = b
	}
	r.commit = arepo.Commit{DID: did, Version: 3, Data: mustAtmos(t, *root), Rev: "3kaaaaaaaaa22", Sig: []byte{1, 2, 3}}
	return r
}

// TestRepoHeadsRepairCategories counts heads the server would repair, one
// category per problem, and leaves a canonical head out of all of them.
func TestRepoHeadsRepairCategories(t *testing.T) {
	var hi, lo string
	for i := 0; hi == "" || lo == ""; i++ {
		k := fmt.Sprintf("app.bsky.feed.post/k%04d", i)
		switch h := imst.HeightForKey([]byte(k)); {
		case h >= 1 && hi == "":
			hi = k
		case h == 0 && lo == "":
			lo = k
		}
	}
	good := buildHeadRepo(t, "did:plc:good", 300)

	// indigo kept the emptied root's height: an entry-less root over lo.
	untrimmed := buildIndigoHeadRepo(t, "did:plc:untrimmed", func(tr *imst.Tree, put func(string)) {
		put(hi)
		if _, err := tr.Remove([]byte(hi)); err != nil {
			t.Fatal(err)
		}
		put(lo)
	})
	delete(untrimmed.records, hi)

	bad := buildIndigoHeadRepo(t, "did:plc:badkey", func(tr *imst.Tree, put func(string)) {
		put("bad coll/k1")
		put("app.bsky.feed.post/k1")
	})
	// Valid MST keys, collections that are not NSIDs: loads, no repair.
	oddColl := buildIndigoHeadRepo(t, "did:plc:oddcoll", func(tr *imst.Tree, put func(string)) {
		put("foo/k1")
		put("a_b/k1")
		put("app.bsky.feed.post/k1")
	})

	// Shorten a root entry's prefix by a byte, as an old import stored.
	prefix := buildHeadRepo(t, "did:plc:prefix", 300)
	nd, err := imst.NodeDataFromCBOR(bytes.NewReader(prefix.blocks[prefix.commit.Data]))
	if err != nil {
		t.Fatal(err)
	}
	edited := false
	var prev []byte
	for i, e := range nd.Entries {
		key := append(append([]byte(nil), prev[:e.PrefixLen]...), e.KeySuffix...)
		if !edited && i > 0 && e.PrefixLen > 0 {
			nd.Entries[i].PrefixLen--
			nd.Entries[i].KeySuffix = key[e.PrefixLen-1:]
			edited = true
		}
		prev = key
	}
	if !edited {
		t.Fatal("fixture root has no entry to edit")
	}
	b, nc, err := nd.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	prefix.commit.Data = mustAtmos(t, *nc)
	prefix.blocks[prefix.commit.Data] = b

	path := writeHeadFixture(t, good, untrimmed, bad, prefix, oddColl)
	db, err := Open(SQLite, path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	r, err := Run(context.Background(), db, SQLite)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct{ scanned, flagged int }{
		KeyHeadMSTAtmosLoad:           {5, 3}, // all but good and oddcoll
		KeyHeadRepairUntrimmedRoot:    {5, 1},
		KeyHeadRepairNonMaximalPrefix: {5, 1},
		KeyHeadRepairInvalidKeys:      {5, 1},
		KeyHeadRepairImpossible:       {5, 0},
		KeyHeadRecordsDiffer:          {5, 0},
		// badkey's "bad coll" is not a valid MST key: counted as invalid.
		KeyHeadNonNSIDCollections: {5, 1},
	}
	for k, w := range want {
		c := r.Categories[k]
		if c.Scanned != w.scanned || c.Flagged != w.flagged {
			t.Errorf("%s: scanned %d flagged %d, want %d/%d (samples %q)", k, c.Scanned, c.Flagged, w.scanned, w.flagged, c.Samples)
		}
	}
	for k, id := range map[string]string{
		KeyHeadRepairUntrimmedRoot:    "did:plc:untrimmed",
		KeyHeadRepairNonMaximalPrefix: "did:plc:prefix",
		KeyHeadRepairInvalidKeys:      "did:plc:badkey",
		KeyHeadNonNSIDCollections:     "did:plc:oddcoll",
	} {
		if s := r.Categories[k].Samples; len(s) != 1 || !strings.Contains(s[0], id) {
			t.Errorf("%s: samples %q, want %s", k, s, id)
		}
	}
}

func mustAtmos(t *testing.T, c cid.Cid) acbor.CID {
	t.Helper()
	a, err := acbor.ParseCIDBytes(c.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// captureStore keeps every block put, under its full CID (the ipfs
// blockstore lists keys by multihash only).
type captureStore struct {
	blockstore.Blockstore
	got map[cid.Cid][]byte
}

func (s *captureStore) Put(ctx context.Context, b blocks.Block) error {
	s.got[b.Cid()] = b.RawData()
	return s.Blockstore.Put(ctx, b)
}
