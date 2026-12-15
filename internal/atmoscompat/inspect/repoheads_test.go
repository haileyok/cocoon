package inspect

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	acbor "github.com/jcalabro/atmos/cbor"
	amst "github.com/jcalabro/atmos/mst"
	arepo "github.com/jcalabro/atmos/repo"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	gormlogger "gorm.io/gorm/logger"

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
		for c, b := range r.blocks {
			if err := gdb.Create(&models.Block{Did: r.did, Cid: c.Bytes(), Rev: "r", Value: b}).Error; err != nil {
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
	}
	for k, w := range want {
		c := r.Categories[k]
		if c.Scanned != w.scanned || c.Flagged != w.flagged {
			t.Errorf("%s: scanned %d flagged %d, want %d/%d (samples %q)", k, c.Scanned, c.Flagged, w.scanned, w.flagged, c.Samples)
		}
	}
}
