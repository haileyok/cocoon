package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	atp "github.com/bluesky-social/indigo/atproto/repo"
	imst "github.com/bluesky-social/indigo/atproto/repo/mst"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	blocks "github.com/ipfs/go-block-format"
	"github.com/ipfs/go-cid"
	blockstore "github.com/ipfs/go-ipfs-blockstore"
	ipld "github.com/ipfs/go-ipld-format"
	"github.com/ipld/go-car"
	"github.com/jcalabro/atmos/cbor"
	atcrypto "github.com/jcalabro/atmos/crypto"
	amst "github.com/jcalabro/atmos/mst"
	"github.com/multiformats/go-multihash"
)

// legacyDB is the old blocks table seen through go-ipfs-blockstore, so the
// frozen legacy code (compat/atmoscompat/legacyrepo, copied here as legacyrepo_baseline_test.go) writes the database
// the server reads. Methods the legacy code does not call are left nil.
type legacyDB struct {
	blockstore.Blockstore
	bs *sqlite_blockstore.SqliteBlockstore
}

func (b legacyDB) Get(_ context.Context, c cid.Cid) (blocks.Block, error) {
	data, err := b.bs.GetRaw(c.Bytes())
	if errors.Is(err, amst.ErrBlockNotFound) {
		return nil, ipld.ErrNotFound{Cid: c}
	}
	if err != nil {
		return nil, err
	}
	return blocks.NewBlockWithCid(data, c)
}

func (b legacyDB) Has(ctx context.Context, c cid.Cid) (bool, error) {
	_, err := b.Get(ctx, c)
	if ipld.IsNotFound(err) {
		return false, nil
	}
	return err == nil, err
}

func (b legacyDB) Put(_ context.Context, blk blocks.Block) error {
	c, err := ipfscompatFromIPFS(blk.Cid())
	if err != nil {
		return err
	}
	return b.bs.PutBlock(c, blk.RawData())
}

func (b legacyDB) DeleteBlock(ctx context.Context, c cid.Cid) error {
	return b.bs.DeleteRaw(ctx, [][]byte{c.Bytes()})
}

// legacyCocoon drives one account the way cocoon before atmos did: the
// frozen legacy applyWrites on a repo cached across batches (RepoMan never
// evicted it), its blocks persisted and its records indexed in the server's
// database.
type legacyCocoon struct {
	t    *testing.T
	s    *Server
	did  string
	key  []byte
	db   legacyDB
	r    *atp.Repo
	head cid.Cid
	rev  string
}

func newLegacyCocoon(t *testing.T, s *Server, acct *testAccount) *legacyCocoon {
	t.Helper()
	ctx := context.Background()
	l := &legacyCocoon{t: t, s: s, did: acct.Did, key: acct.SigningKey, db: legacyDB{bs: s.getBlockstore(ctx, acct.Did)}}
	head, commit, err := lrepoGenesis(ctx, l.db, acct.Did, acct.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	if l.r, err = lrepoOpenRepo(ctx, l.db, head, acct.Did); err != nil {
		t.Fatal(err)
	}
	l.setHead(head, commit.Rev)
	return l
}

func (l *legacyCocoon) setHead(head cid.Cid, rev string) {
	l.t.Helper()
	if err := l.s.UpdateRepo(context.Background(), l.did, toAtmos(l.t, head), rev); err != nil {
		l.t.Fatal(err)
	}
	l.head, l.rev = head, rev
}

// legacyWrite is a create (record != nil) or a delete at path.
type legacyWrite struct {
	path   string
	record MarshalableMap
}

// apply runs one batch through the legacy code and indexes its records
// with indexRecords, as the old applyWrites did.
func (l *legacyCocoon) apply(writes ...legacyWrite) {
	l.t.Helper()
	ctx := context.Background()
	var lw []lrepoWrite
	var entries []models.Record
	for _, w := range writes {
		nsid, rkey, _ := strings.Cut(w.path, "/")
		if w.record == nil {
			lw = append(lw, lrepoWrite{Path: w.path})
			var old models.Record
			if err := l.s.db.Raw(ctx, "SELECT value FROM records WHERE did = ? AND nsid = ? AND rkey = ?", nil, l.did, nsid, rkey).Scan(&old).Error; err != nil {
				l.t.Fatal(err)
			}
			entries = append(entries, models.Record{Did: l.did, Nsid: nsid, Rkey: rkey, Value: old.Value})
			continue
		}
		b, err := lexdata.EncodeCBOR(map[string]any(w.record))
		if err != nil {
			l.t.Fatal(err)
		}
		lw = append(lw, lrepoWrite{Path: w.path, Record: b})
		entries = append(entries, models.Record{Did: l.did, CreatedAt: time.Now().Format(time.RFC3339Nano), Nsid: nsid, Rkey: rkey, Cid: cbor.ComputeCID(cbor.CodecDagCBOR, b).String(), Value: b})
	}
	res, err := lrepoApply(ctx, l.db, l.r, l.head, lw, l.key)
	if err != nil {
		l.t.Fatalf("legacy apply: %v", err)
	}
	if err := lrepoPersist(ctx, l.db, res); err != nil {
		l.t.Fatal(err)
	}
	if err := l.s.db.Transaction(ctx, func(tx *db.DB) error {
		_, _, err := indexRecords(ctx, tx, l.did, res.Signed.Rev, entries, nil, nil)
		return err
	}); err != nil {
		l.t.Fatal(err)
	}
	l.setHead(res.Commit, res.Signed.Rev)
}

// recommitData replaces the head's tree root with data in a new signed
// commit, as an import storing that tree did.
func (l *legacyCocoon) recommitData(data cid.Cid) {
	l.t.Helper()
	ctx := context.Background()
	blk, err := l.db.Get(ctx, l.head)
	if err != nil {
		l.t.Fatal(err)
	}
	var c atp.Commit
	if err := c.UnmarshalCBOR(bytes.NewReader(blk.RawData())); err != nil {
		l.t.Fatal(err)
	}
	c.Data = data
	c.Rev = l.r.Clock.Next().String()
	key, err := atcrypto.ParsePrivateK256(l.key)
	if err != nil {
		l.t.Fatal(err)
	}
	if err := signCommit(&c, key); err != nil {
		l.t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := c.MarshalCBOR(&buf); err != nil {
		l.t.Fatal(err)
	}
	cc, err := cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256).Sum(buf.Bytes())
	if err != nil {
		l.t.Fatal(err)
	}
	nb, _ := blocks.NewBlockWithCid(buf.Bytes(), cc)
	if err := l.db.Put(ctx, nb); err != nil {
		l.t.Fatal(err)
	}
	l.setHead(cc, c.Rev)
}

// editNode applies edit to the first node (depth first from the head's
// root) it changes, re-encodes the node's ancestors and commits the result.
func (l *legacyCocoon) editNode(edit func(nd *imst.NodeData) bool) {
	t := l.t
	t.Helper()
	ctx := context.Background()
	blk, err := l.db.Get(ctx, l.head)
	if err != nil {
		t.Fatal(err)
	}
	var c atp.Commit
	if err := c.UnmarshalCBOR(bytes.NewReader(blk.RawData())); err != nil {
		t.Fatal(err)
	}
	var visit func(c cid.Cid) (cid.Cid, bool)
	visit = func(c cid.Cid) (cid.Cid, bool) {
		blk, err := l.db.Get(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		nd, err := imst.NodeDataFromCBOR(bytes.NewReader(blk.RawData()))
		if err != nil {
			t.Fatal(err)
		}
		changed := edit(nd)
		if !changed && nd.Left != nil {
			if nc, ok := visit(*nd.Left); ok {
				nd.Left, changed = &nc, true
			}
		}
		for i := range nd.Entries {
			if changed {
				break
			}
			if r := nd.Entries[i].Right; r != nil {
				if nc, ok := visit(*r); ok {
					nd.Entries[i].Right, changed = &nc, true
				}
			}
		}
		if !changed {
			return c, false
		}
		b, nc, err := nd.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		nb, _ := blocks.NewBlockWithCid(b, *nc)
		if err := l.db.Put(ctx, nb); err != nil {
			t.Fatal(err)
		}
		return *nc, true
	}
	nc, ok := visit(c.Data)
	if !ok {
		t.Fatal("no node to edit")
	}
	l.recommitData(nc)
}

// headCheck runs the lenient check on the stored head's tree.
func headCheck(t *testing.T, s *Server, did string) (*repocore.TreeCheck, *models.Repo) {
	t.Helper()
	urepo, err := s.getRepoActorByDid(context.Background(), did)
	if err != nil {
		t.Fatal(err)
	}
	head, err := cbor.ParseCIDBytes(urepo.Repo.Root)
	if err != nil {
		t.Fatal(err)
	}
	bs := s.getBlockstore(context.Background(), did)
	commit, err := readRepoCommit(bs, head)
	if err != nil {
		t.Fatal(err)
	}
	tc, err := repocore.CheckTree(bs, commit.Data)
	if err != nil {
		t.Fatal(err)
	}
	return tc, &urepo.Repo
}

// repairKeys returns post rkeys whose keys have MST height >= 1 and 0.
func repairKeys() (hi, lo string) {
	for i := 0; ; i++ {
		rk := fmt.Sprintf("k%04d", i)
		h := imst.HeightForKey([]byte("app.bsky.feed.post/" + rk))
		if h >= 1 && hi == "" {
			hi = rk
		}
		if h == 0 && lo == "" {
			lo = rk
		}
		if hi != "" && lo != "" {
			return hi, lo
		}
	}
}

func post(text string) MarshalableMap { return *rmPostRecord(text) }

// blockRows returns every block row's CID bytes for did.
func blockRows(t *testing.T, s *Server, did string) map[string]bool {
	t.Helper()
	var cids [][]byte
	if err := s.db.Client().Raw("SELECT cid FROM blocks WHERE did = ?", did).Scan(&cids).Error; err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, c := range cids {
		out[string(c)] = true
	}
	return out
}

func leafMap(ls []repocore.Leaf) map[string]cbor.CID {
	m := map[string]cbor.CID{}
	for _, l := range ls {
		m[l.Key] = l.Value
	}
	return m
}

func sortedKeys(m map[string]cbor.CID) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// nextEvent waits for the next firehose event.
func nextEvent(t *testing.T, evts <-chan *firehose.Event) *firehose.Event {
	t.Helper()
	select {
	case evt := <-evts:
		return evt
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for an event")
		return nil
	}
}

// writeAfterRepair checks a write on a head that needs repair: the
// repair's #sync, then the write's #commit against the repaired tree, and
// the final tree holding want plus the write.
func writeAfterRepair(t *testing.T, s *Server, did string, want map[string]cbor.CID) {
	t.Helper()
	ctx := context.Background()
	evts, cancel, err := s.evtman.Subscribe(ctx, "test", func(*firehose.Event) bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()

	mustApply(t, s, did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("zafter"), Record: rmPostRecord("after")})

	sync := nextEvent(t, evts)
	if sync.RepoSync == nil {
		t.Fatalf("first event after a repairing write: want #sync, got %+v", sync)
	}
	if sync.RepoSync.DID != did {
		t.Fatalf("#sync did = %s", sync.RepoSync.DID)
	}
	cr, err := car.NewCarReader(bytes.NewReader(sync.RepoSync.Blocks))
	if err != nil {
		t.Fatal(err)
	}
	// The write deletes the superseded repaired commit, as any write does,
	// so read it from the #sync CAR.
	carStore := amst.NewMemBlockStore()
	for {
		blk, err := cr.Next()
		if err != nil {
			break
		}
		if err := carStore.PutBlock(toAtmos(t, blk.Cid()), blk.RawData()); err != nil {
			t.Fatal(err)
		}
	}
	rc, err := readRepoCommit(carStore, toAtmos(t, cr.Header.Roots[0]))
	if err != nil {
		t.Fatalf("repaired commit: %v", err)
	}
	if rc.Rev != sync.RepoSync.Rev {
		t.Fatalf("#sync rev %s, commit rev %s", sync.RepoSync.Rev, rc.Rev)
	}
	bs := s.getBlockstore(ctx, did)

	commit := nextEvent(t, evts)
	if commit.RepoCommit == nil {
		t.Fatalf("second event: want #commit, got %+v", commit)
	}
	if !commit.RepoCommit.Since.HasVal() || commit.RepoCommit.Since.Val() != rc.Rev {
		t.Fatalf("#commit since = %v, want the repaired rev %s", commit.RepoCommit.Since, rc.Rev)
	}
	if !commit.RepoCommit.PrevData.HasVal() || cid.MustParse(commit.RepoCommit.PrevData.Val().Link) != ipfscompatToIPFS(rc.Data) {
		t.Fatalf("#commit prevData = %v, want the repaired tree %s", commit.RepoCommit.PrevData, rc.Data)
	}
	if _, err := atp.VerifyCommitMessage(ctx, toIndigoCommit(t, commit.RepoCommit)); err != nil {
		t.Fatalf("relay verification of the write after repair: %v", err)
	}

	// The relay check above inverted the write against the repaired tree
	// root, so the repaired tree is the final tree without the write. The
	// final tree opens strictly and has every wanted leaf plus the write.
	r, err := s.openTestRepo(t, did, currentRoot(t, s, did))
	if err != nil {
		t.Fatalf("open after write: %v", err)
	}
	final := treeLeaves(t, r)
	if len(final) != len(want)+1 {
		t.Fatalf("after write: %d leaves, want %d", len(final), len(want)+1)
	}
	for k, v := range want {
		if final[k] != ipfscompatToIPFS(v) {
			t.Fatalf("after write: leaf %s = %s, want %s", k, final[k], v)
		}
	}
	if _, ok := final["app.bsky.feed.post/zafter"]; !ok {
		t.Fatal("the write is missing")
	}
	// Nothing reachable from the head was freed.
	if _, err := repocore.Reachable(bs, toAtmos(t, currentRoot(t, s, did))); err != nil {
		t.Fatalf("head not fully stored: %v", err)
	}
	// A second write takes the normal path: no more #sync.
	mustApply(t, s, did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("zafter2"), Record: rmPostRecord("after2")})
	if evt := nextEvent(t, evts); evt.RepoCommit == nil {
		t.Fatalf("write on a repaired repo: want only #commit, got %+v", evt)
	}
}

func newRepairServer(t *testing.T) (*Server, *testAccount) {
	t.Helper()
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	s.repoman = NewRepoMan(s)
	return s, s.createTestAccount(t, "alice.pds.test")
}

// TestRepairUntrimmedRoot: indigo's remove kept an emptied root's height,
// and RepoMan kept the repo cached, so emptying a repo whose root was at
// height >= 1 and then creating a lower key wrote an entry-less root over
// the real top node. atmos refuses that tree; the next write repairs it.
func TestRepairUntrimmedRoot(t *testing.T) {
	hi, lo := repairKeys()
	for _, tc := range []struct {
		name    string
		batches [][]legacyWrite
	}{
		{"separate batches", [][]legacyWrite{
			{{path: "app.bsky.feed.post/" + hi, record: post("a")}},
			{{path: "app.bsky.feed.post/" + hi}},
			{{path: "app.bsky.feed.post/" + lo, record: post("b")}},
		}},
		{"one batch", [][]legacyWrite{
			{{path: "app.bsky.feed.post/" + hi, record: post("a")}},
			{{path: "app.bsky.feed.post/" + hi}, {path: "app.bsky.feed.post/" + lo, record: post("b")}},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, acct := newRepairServer(t)
			l := newLegacyCocoon(t, s, acct)
			for _, b := range tc.batches {
				l.apply(b...)
			}
			check, _ := headCheck(t, s, acct.Did)
			// The fixture must be the bug, else the test proves nothing.
			if !check.UntrimmedRoot || check.NonMaximalPrefix || len(check.InvalidKeys) > 0 {
				t.Fatalf("fixture is not an untrimmed root: %v", check.Problems())
			}
			if _, err := s.openTestRepo(t, acct.Did, l.head); !errors.Is(err, amst.ErrInvalidTree) {
				t.Fatalf("atmos opened the untrimmed head (err %v); the fixture no longer exercises the repair", err)
			}
			writeAfterRepair(t, s, acct.Did, leafMap(check.Leaves))
		})
	}
}

// TestRepairNonMaximalPrefix: the old import stored nodes whose entries
// share less of a key with the previous entry than they could.
func TestRepairNonMaximalPrefix(t *testing.T) {
	s, acct := newRepairServer(t)
	l := newLegacyCocoon(t, s, acct)
	var ws []legacyWrite
	for i := range 12 {
		ws = append(ws, legacyWrite{path: fmt.Sprintf("app.bsky.feed.post/p%02d", i), record: post(fmt.Sprint(i))})
	}
	l.apply(ws...)

	// Shorten one entry's prefix by a byte, as an import of such a CAR
	// stored it.
	l.editNode(func(nd *imst.NodeData) bool {
		var prev []byte
		for i, e := range nd.Entries {
			key := append(append([]byte(nil), prev[:e.PrefixLen]...), e.KeySuffix...)
			if i > 0 && e.PrefixLen > 0 {
				nd.Entries[i].PrefixLen--
				nd.Entries[i].KeySuffix = key[e.PrefixLen-1:]
				return true
			}
			prev = key
		}
		return false
	})

	check, _ := headCheck(t, s, acct.Did)
	if !check.NonMaximalPrefix || check.UntrimmedRoot || len(check.InvalidKeys) > 0 || len(check.Leaves) != 12 {
		t.Fatalf("fixture: problems %v, %d leaves", check.Problems(), len(check.Leaves))
	}
	if _, err := s.openTestRepo(t, acct.Did, l.head); !errors.Is(err, amst.ErrInvalidTree) {
		t.Fatalf("atmos opened the non-maximal head (err %v)", err)
	}
	writeAfterRepair(t, s, acct.Did, leafMap(check.Leaves))
}

// TestRepairDropsInvalidKeys: old applyWrites did not check the collection
// and indigo checked only a key's length, so keys like "bad coll/k1" got
// into trees. Hailey's decision: drop them (and their index rows, through
// the delete accounting), keep everything else.
func TestRepairDropsInvalidKeys(t *testing.T) {
	s, acct := newRepairServer(t)
	shared, sharedRec := blobRecord(t, "shared media")
	only, onlyRec := blobRecord(t, "bad-only media")
	uploadTestBlob(t, s, acct, "shared media")
	uploadTestBlob(t, s, acct, "bad-only media")

	l := newLegacyCocoon(t, s, acct)
	l.apply(
		legacyWrite{path: "bad coll/k1", record: sharedRec},
		legacyWrite{path: "bad coll/k2", record: onlyRec},
		legacyWrite{path: "app.bsky.feed.post/k1", record: sharedRec},
		legacyWrite{path: "app.bsky.feed.post/k2", record: post("plain")},
	)
	assertBlobRefs(t, s, acct.Did, shared, 2)
	assertBlobRefs(t, s, acct.Did, only, 1)

	check, _ := headCheck(t, s, acct.Did)
	if fmt.Sprint(check.InvalidKeys) != "[bad coll/k1 bad coll/k2]" || check.UntrimmedRoot || check.NonMaximalPrefix {
		t.Fatalf("fixture: problems %v, invalid %v", check.Problems(), check.InvalidKeys)
	}
	if _, err := s.openTestRepo(t, acct.Did, l.head); !errors.Is(err, amst.ErrInvalidTree) {
		t.Fatalf("atmos opened the head with invalid keys (err %v)", err)
	}
	keep, drop := check.Split()
	if len(keep) != 2 || len(drop) != 2 {
		t.Fatalf("split: keep %d drop %d", len(keep), len(drop))
	}
	before := blockRows(t, s, acct.Did)

	writeAfterRepair(t, s, acct.Did, leafMap(keep))

	// Exactly the bad keys' rows are gone.
	var rows []models.Record
	if err := s.db.Client().Where("did = ?", acct.Did).Order("nsid, rkey").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rows {
		got = append(got, r.Nsid+"/"+r.Rkey)
	}
	if want := "[app.bsky.feed.post/k1 app.bsky.feed.post/k2 app.bsky.feed.post/zafter app.bsky.feed.post/zafter2]"; fmt.Sprint(got) != want {
		t.Fatalf("records after repair: %v, want %s", got, want)
	}
	var badRefs int64
	if err := s.db.Client().Raw("SELECT COUNT(*) FROM public_blob_refs WHERE did = ? AND nsid = ?", acct.Did, "bad coll").Scan(&badRefs).Error; err != nil {
		t.Fatal(err)
	}
	if badRefs != 0 {
		t.Fatalf("%d public blob refs left for dropped records", badRefs)
	}
	// The shared blob is still named by a kept record: one ref, kept.
	assertBlobRefs(t, s, acct.Did, shared, 1)
	// The blob only a dropped record named is released as a delete would.
	var n int64
	if err := s.db.Client().Model(&models.Blob{}).Where("did = ? AND cid = ?", acct.Did, only.Bytes()).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatal("blob named only by a dropped record was not released")
	}
	// The dropped records' blocks are left for GC, not deleted by the repair.
	for _, l := range drop {
		if !before[string(l.Value.Bytes())] || !blockExists(t, s, acct.Did, ipfscompatToIPFS(l.Value)) {
			t.Fatalf("dropped record block %s was deleted", l.Value)
		}
	}
}

// legacyDropFixture is a legacy head that the next write must repair by
// dropping "bad coll/x", the only record naming blob (rec is its value).
// app.bsky.feed.post/k1 holds post("old"); stale is the CID of the version
// it held before, post("older").
func legacyDropFixture(t *testing.T) (s *Server, acct *testAccount, blob cbor.CID, rec MarshalableMap, stale cbor.CID) {
	t.Helper()
	s, acct = newRepairServer(t)
	blob, rec = blobRecord(t, "legacy media")
	uploadTestBlob(t, s, acct, "legacy media")
	l := newLegacyCocoon(t, s, acct)
	l.apply(legacyWrite{path: "bad coll/x", record: rec}, legacyWrite{path: "app.bsky.feed.post/k1", record: post("older")})
	l.apply(legacyWrite{path: "app.bsky.feed.post/k1"})
	l.apply(legacyWrite{path: "app.bsky.feed.post/k1", record: post("old")})
	assertBlobRefs(t, s, acct.Did, blob, 1)
	if check, _ := headCheck(t, s, acct.Did); fmt.Sprint(check.InvalidKeys) != "[bad coll/x]" {
		t.Fatalf("fixture: invalid keys %v", check.InvalidKeys)
	}
	older, err := lexdata.EncodeCBOR(map[string]any(post("older")))
	if err != nil {
		t.Fatal(err)
	}
	return s, acct, blob, rec, cbor.ComputeCID(cbor.CodecDagCBOR, older)
}

// recordPaths lists did's records index rows as collection/rkey.
func recordPaths(t *testing.T, s *Server, did string) []string {
	t.Helper()
	var rows []models.Record
	if err := s.db.Client().Where("did = ?", did).Order("nsid, rkey").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		out = append(out, r.Nsid+"/"+r.Rkey)
	}
	return out
}

// A refused or empty write must not commit the repair it needs, even if it
// fails after #sync has been stored in its transaction. Check the records
// and blobs as well as the head.
func TestRepairRequiresCommittedWrite(t *testing.T) {
	_, unuploaded := blobRecord(t, "never uploaded")
	for _, tc := range []struct {
		name string
		code int
		want string
		// record is the value put at k1; nil puts post("new").
		record MarshalableMap
		// staleSwap sends k1's previous version as swapRecord.
		staleSwap bool
		// scopes, if set, makes the caller an OAuth client holding them.
		scopes []string
		// failCommit makes storing the #commit event fail.
		failCommit bool
	}{
		{name: "stale record", code: 400, want: "InvalidSwap", staleSwap: true},
		{name: "create permission only", code: 403, want: "ScopeMissingError", scopes: []string{"repo:app.bsky.feed.post?action=create"}},
		{name: "no change", code: 200, record: post("old")},
		{name: "commit event fails", code: 500, failCommit: true},
		// Refused by blob verification in indexRecords, inside the write's
		// transaction, after the repair has been stored in it.
		{name: "blob not uploaded", code: 400, want: "BlobNotFound", record: unuploaded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, acct, _, _, stale := legacyDropFixture(t)
			before := importState(t, s, acct.Did)
			broadcasts := 0
			s.evtpersister.SetEventBroadcaster(func(*firehose.Event) { broadcasts++ })

			record := tc.record
			if record == nil {
				record = post("new")
			}
			req := map[string]any{"repo": acct.Did, "collection": "app.bsky.feed.post", "rkey": "k1", "record": record, "validate": false}
			if tc.staleSwap {
				req["swapRecord"] = stale.String()
			}
			if tc.failCommit {
				if err := s.db.Client().Exec(`CREATE TRIGGER fail_commit BEFORE INSERT ON event_records
					WHEN NEW.type = 'commit' BEGIN SELECT RAISE(ABORT, 'commit failed'); END`).Error; err != nil {
					t.Fatal(err)
				}
			}
			body, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			c, w := newRequestContext(http.MethodPost, "/xrpc/com.atproto.repo.putRecord", string(body), nil)
			c.Set("repo", mustRepoActor(t, s, acct.Did))
			c.Set("credentialKind", credentialLegacyAccess)
			if tc.scopes != nil {
				c.Set("credentialKind", credentialOAuth)
				c.Set("scopes", tc.scopes)
			}
			callHandler(t, s.handlePutRecord, c)
			if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.want) {
				t.Fatalf("putRecord: got %d %s, want %d %s", w.Code, w.Body.String(), tc.code, tc.want)
			}
			if events := eventTypesFor(t, s, acct.Did); len(events) != 0 || broadcasts != 0 {
				t.Errorf("stored %v, broadcast %d events without a write", events, broadcasts)
			}
			if !reflect.DeepEqual(before, importState(t, s, acct.Did)) {
				t.Fatal("uncommitted edit changed the repository or its blobs")
			}
			if rev := mustRepoActor(t, s, acct.Did).Repo.CheckedRev; rev != "" {
				t.Errorf("a tree that needs repair counts as checked at %s", rev)
			}
		})
	}
}

// A deactivated account's writes store no event (rm.db.Transaction, not
// persistWith), but a refused write must still leave the repair uncommitted,
// and an accepted one commits it with the write.
func TestRepairDeactivatedAccount(t *testing.T) {
	s, acct, blob, rec, _ := legacyDropFixture(t)
	if err := s.db.Client().Exec("UPDATE repos SET deactivated = ? WHERE did = ?", true, acct.Did).Error; err != nil {
		t.Fatal(err)
	}
	apply := func(op Op) error {
		urepo, err := s.getRepoActorByDid(context.Background(), acct.Did)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.repoman.applyWrites(context.Background(), urepo.Repo, []Op{op}, nil, nil)
		return err
	}
	before := importState(t, s, acct.Did)
	// A create of a key that holds a record is refused.
	if err := apply(Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("k1"), Record: rmPostRecord("dup")}); !errors.Is(err, errInvalidWrite) {
		t.Fatalf("create over k1: %v, want errInvalidWrite", err)
	}
	if !reflect.DeepEqual(before, importState(t, s, acct.Did)) {
		t.Fatal("refused write changed the repository or its blobs")
	}
	// This one reuses the blob only the dropped record named.
	if err := apply(Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("k2"), Record: &rec}); err != nil {
		t.Fatalf("write: %v", err)
	}
	if events := eventTypesFor(t, s, acct.Did); len(events) != 0 {
		t.Errorf("deactivated account stored events %v", events)
	}
	if _, err := s.openTestRepo(t, acct.Did, currentRoot(t, s, acct.Did)); err != nil {
		t.Fatalf("head does not open after the write: %v", err)
	}
	if got := fmt.Sprint(recordPaths(t, s, acct.Did)); got != "[app.bsky.feed.post/k1 app.bsky.feed.post/k2]" {
		t.Fatalf("records %s", got)
	}
	assertBlobRefs(t, s, acct.Did, blob, 1)
}

// Writers racing on a head that needs repair: the repo write lock lets the
// first repair it, so the stream is one #sync, then one #commit per write,
// each since the one before. The first #commit inverts to the #sync's tree.
func TestRepairConcurrentWrites(t *testing.T) {
	s, acct, _, _, _ := legacyDropFixture(t)
	var mu sync.Mutex
	var sent []*firehose.Event
	s.evtpersister.SetEventBroadcaster(func(e *firehose.Event) {
		mu.Lock()
		defer mu.Unlock()
		sent = append(sent, e)
	})
	const n = 8
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Go(func() {
			urepo, err := s.getRepoActorByDid(context.Background(), acct.Did)
			if err != nil {
				errs[i] = err
				return
			}
			_, errs[i] = s.repoman.applyWrites(context.Background(), urepo.Repo, []Op{{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr(fmt.Sprintf("c%d", i)), Record: rmPostRecord("x")}}, nil, nil)
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("writer %d: %v", i, err)
		}
	}
	if types := eventTypesFor(t, s, acct.Did); fmt.Sprint(types) != "[sync"+strings.Repeat(" commit", n)+"]" {
		t.Fatalf("stored %v, want one #sync then %d #commits", types, n)
	}
	if len(sent) != n+1 || sent[0].RepoSync == nil {
		t.Fatalf("broadcast %d events, want #sync first", len(sent))
	}
	// The repaired commit, from the #sync's CAR.
	cr, err := car.NewCarReader(bytes.NewReader(sent[0].RepoSync.Blocks))
	if err != nil {
		t.Fatal(err)
	}
	store := amst.NewMemBlockStore()
	for {
		blk, err := cr.Next()
		if err != nil {
			break
		}
		if err := store.PutBlock(toAtmos(t, blk.Cid()), blk.RawData()); err != nil {
			t.Fatal(err)
		}
	}
	repaired, err := readRepoCommit(store, toAtmos(t, cr.Header.Roots[0]))
	if err != nil {
		t.Fatal(err)
	}
	if first := sent[1].RepoCommit; first == nil || first.PrevData.Val().Link != repaired.Data.String() {
		t.Fatalf("first #commit does not start from the #sync's tree %s", repaired.Data)
	}
	prev := sent[0].RepoSync.Rev
	for i, e := range sent[1:] {
		if e.RepoCommit == nil || e.RepoCommit.Since.Val() != prev || e.RepoCommit.Rev <= prev {
			t.Fatalf("event %d breaks the chain after rev %s", i+1, prev)
		}
		verifyCommitEvent(t, acct, e.RepoCommit)
		prev = e.RepoCommit.Rev
	}
	if got := recordPaths(t, s, acct.Did); len(got) != n+1 {
		t.Fatalf("records %v, want k1 and %d writes", got, n)
	}
}

// The first write can use a blob whose only previous reference the repair drops.
func TestRepairKeepsBlobUsedByWrite(t *testing.T) {
	s, acct := newRepairServer(t)
	blob, rec := blobRecord(t, "legacy media")
	uploadTestBlob(t, s, acct, "legacy media")
	l := newLegacyCocoon(t, s, acct)
	l.apply(legacyWrite{path: "bad coll/x", record: rec})
	var sent []*firehose.Event
	s.evtpersister.SetEventBroadcaster(func(e *firehose.Event) {
		if types := eventTypesFor(t, s, acct.Did); fmt.Sprint(types) != "[sync commit]" {
			t.Errorf("broadcast before both events were stored: %v", types)
		}
		sent = append(sent, e)
	})
	mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("k1"), Record: &rec})
	assertBlobRefs(t, s, acct.Did, blob, 1)
	assertListedBlobs(t, s, acct.Did, blob)
	if len(sent) != 2 || sent[0].RepoSync == nil || sent[1].RepoCommit == nil {
		t.Fatal("expected #sync followed by #commit")
	}
}

// TestRepairLeavesBlocks checks the repair itself deletes no block row,
// and that a head that loads is never repaired.
func TestRepairLeavesBlocks(t *testing.T) {
	hi, lo := repairKeys()
	s, acct := newRepairServer(t)
	l := newLegacyCocoon(t, s, acct)
	l.apply(legacyWrite{path: "app.bsky.feed.post/" + hi, record: post("a")})
	l.apply(legacyWrite{path: "app.bsky.feed.post/" + hi})
	l.apply(legacyWrite{path: "app.bsky.feed.post/" + lo, record: post("b")}, legacyWrite{path: "bad coll/x", record: post("c")})

	before := blockRows(t, s, acct.Did)
	_, repo := headCheck(t, s, acct.Did)
	head, rev, err := s.repairRepoHead(context.Background(), *repo, repairOpts{})
	if err != nil {
		t.Fatal(err)
	}
	after := blockRows(t, s, acct.Did)
	for c := range before {
		if !after[c] {
			t.Fatalf("repair deleted block %x", c)
		}
	}
	if len(after) <= len(before) {
		t.Fatal("repair wrote no blocks")
	}
	check, repo2 := headCheck(t, s, acct.Did)
	if check.NeedsRepair() || repo2.Rev != rev || !bytes.Equal(repo2.Root, head.Bytes()) {
		t.Fatalf("after repair: problems %v, rev %s/%s", check.Problems(), repo2.Rev, rev)
	}
	if rev <= repo.Rev {
		t.Fatalf("repair rev %s does not follow %s", rev, repo.Rev)
	}

	// Negative control: a healthy head is refused, not rewritten.
	if _, _, err := s.repairRepoHead(context.Background(), *repo2, repairOpts{}); err == nil {
		t.Fatal("repaired a head that needs no repair")
	}
	if got := blockRows(t, s, acct.Did); len(got) != len(after) {
		t.Fatal("refused repair wrote blocks")
	}
	// A stale head (moved since read) loses the compare-and-swap.
	if _, _, err := s.repairRepoHead(context.Background(), *repo, repairOpts{}); !errors.Is(err, errRepairConflict) {
		t.Fatalf("repair of a superseded head: %v, want errRepairConflict", err)
	}
}

// TestRepairNegativeControl: a legacy repo atmos loads is written the
// normal way, with no #sync, no repair, and the same leaves.
func TestRepairNegativeControl(t *testing.T) {
	hi, lo := repairKeys()
	s, acct := newRepairServer(t)
	l := newLegacyCocoon(t, s, acct)
	l.apply(legacyWrite{path: "app.bsky.feed.post/" + hi, record: post("a")}, legacyWrite{path: "app.bsky.feed.post/" + lo, record: post("b")})
	l.apply(legacyWrite{path: "app.bsky.feed.post/" + hi})
	check, _ := headCheck(t, s, acct.Did)
	if check.NeedsRepair() {
		t.Fatalf("control fixture needs repair: %v", check.Problems())
	}
	ctx := context.Background()
	evts, cancel, err := s.evtman.Subscribe(ctx, "test", func(*firehose.Event) bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	before := l.head
	mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("zafter"), Record: rmPostRecord("after")})
	evt := nextEvent(t, evts)
	if evt.RepoCommit == nil {
		t.Fatalf("want #commit, got %+v", evt)
	}
	if !evt.RepoCommit.Since.HasVal() || evt.RepoCommit.Since.Val() != l.rev {
		t.Fatalf("since = %v, want the legacy rev %s (no repair commit in between)", evt.RepoCommit.Since, l.rev)
	}
	if cid.MustParse(evt.RepoCommit.Commit.Link) == before {
		t.Fatal("head did not move")
	}
}

// TestRecommitRepairs: the recommit migration repairs a head it cannot open.
func TestRecommitRepairs(t *testing.T) {
	hi, lo := repairKeys()
	s, acct := newRepairServer(t)
	l := newLegacyCocoon(t, s, acct)
	l.apply(legacyWrite{path: "app.bsky.feed.post/" + hi, record: post("a")})
	l.apply(legacyWrite{path: "app.bsky.feed.post/" + hi})
	l.apply(legacyWrite{path: "app.bsky.feed.post/" + lo, record: post("b")})
	check, _ := headCheck(t, s, acct.Did)
	if !check.UntrimmedRoot {
		t.Fatal("fixture is not an untrimmed root")
	}
	if err := s.db.Exec(context.Background(), "UPDATE repos SET rev = ? WHERE did = ?", nil, badRev, acct.Did).Error; err != nil {
		t.Fatal(err)
	}
	results, err := RunRecommitMigration(context.Background(), s.db.Client(), RecommitOptions{Dids: []string{acct.Did}})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Err != nil || !results[0].Recommitted {
		t.Fatalf("recommit: %+v", results)
	}
	after, repo := headCheck(t, s, acct.Did)
	if after.NeedsRepair() || !isValidRev(repo.Rev) || fmt.Sprint(leafMap(after.Leaves)) != fmt.Sprint(leafMap(check.Leaves)) {
		t.Fatalf("after recommit: problems %v rev %s leaves %v", after.Problems(), repo.Rev, after.Leaves)
	}
	if types := eventTypesFor(t, s, acct.Did); !contains(types, "sync") {
		t.Fatalf("no #sync after recommit repair: %v", types)
	}
}

// TestApplyWritesRejectsInvalidCollection: a collection that is not an NSID
// is a 400 at the handler and refused by applyWrites before the tree.
func TestApplyWritesRejectsInvalidCollection(t *testing.T) {
	s, acct := newRepairServer(t)
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	for _, coll := range []string{"bad coll", "a/b", "", "é.x", "app.bsky"} {
		body := fmt.Sprintf(`{"repo":%q,"writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":%q,"rkey":"k1","value":{"$type":"x.y.z"}}]}`, acct.Did, coll)
		c, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.repo.applyWrites", body, nil)
		c.Set("repo", mustRepoActor(t, s, acct.Did))
		c.Set("credentialKind", credentialLegacyAccess)
		if err := s.handleApplyWrites(c); err != nil {
			c.Error(err)
		}
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "InvalidRequest") {
			t.Fatalf("collection %q: %d %s", coll, rec.Code, rec.Body.String())
		}
		urepo, _ := s.getRepoActorByDid(context.Background(), acct.Did)
		if _, err := s.repoman.applyWrites(context.Background(), urepo.Repo, []Op{{Type: OpTypeCreate, Collection: coll, Rkey: strPtr("k1"), Record: rmPostRecord("a")}}, nil, nil); !errors.Is(err, errInvalidCollection) {
			t.Fatalf("applyWrites collection %q: %v", coll, err)
		}
	}
	// Control: a valid collection passes both.
	mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("k1"), Record: rmPostRecord("a")})
}

// repairState is everything a refused or rolled-back repair must leave as it
// was: the head, the rev, the records rows, the block rows and the events.
func repairState(t *testing.T, s *Server, did string) string {
	t.Helper()
	var repo models.Repo
	if err := s.db.Client().Where("did = ?", did).First(&repo).Error; err != nil {
		t.Fatal(err)
	}
	var rows []models.Record
	if err := s.db.Client().Where("did = ?", did).Order("nsid, rkey").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	var recs []string
	for _, r := range rows {
		recs = append(recs, r.Nsid+"/"+r.Rkey+"="+r.Cid)
	}
	var events int64
	_ = s.db.Client().Raw("SELECT COUNT(*) FROM event_records WHERE did = ?", did).Scan(&events).Error
	return fmt.Sprintf("root %x rev %s records %v blocks %d events %d", repo.Root, repo.Rev, recs, len(blockRows(t, s, did)), events)
}

// noEvent checks nothing was broadcast.
func noEvent(t *testing.T, evts <-chan *firehose.Event) {
	t.Helper()
	select {
	case evt := <-evts:
		t.Fatalf("unexpected event %+v", evt)
	case <-time.After(200 * time.Millisecond):
	}
}

// untrimmedFixture writes an untrimmed root with the legacy code: hi is
// created and deleted, then n lower keys are created.
func untrimmedFixture(t *testing.T, s *Server, acct *testAccount, minHeight, n int) *legacyCocoon {
	t.Helper()
	var hi string
	var lows []string
	for i := 0; hi == "" || len(lows) < n; i++ {
		rk := fmt.Sprintf("k%04d", i)
		h := imst.HeightForKey([]byte("app.bsky.feed.post/" + rk))
		switch {
		case h >= minHeight && hi == "":
			hi = rk
		case h < minHeight && len(lows) < n:
			lows = append(lows, rk)
		}
	}
	l := newLegacyCocoon(t, s, acct)
	l.apply(legacyWrite{path: "app.bsky.feed.post/" + hi, record: post("hi")})
	l.apply(legacyWrite{path: "app.bsky.feed.post/" + hi})
	var ws []legacyWrite
	for _, rk := range lows {
		ws = append(ws, legacyWrite{path: "app.bsky.feed.post/" + rk, record: post(rk)})
	}
	l.apply(ws...)
	check, _ := headCheck(t, s, acct.Did)
	if !check.UntrimmedRoot || len(check.Leaves) != n {
		t.Fatalf("fixture: problems %v, %d leaves", check.Problems(), len(check.Leaves))
	}
	return l
}

// TestRepairSyncIsAtomic: the #sync is stored in the transaction that moves
// the head. If the event cannot be stored, nothing changes.
func TestRepairSyncIsAtomic(t *testing.T) {
	s, acct := newRepairServer(t)
	l := untrimmedFixture(t, s, acct, 1, 1)
	ctx := context.Background()
	evts, cancel, err := s.evtman.Subscribe(ctx, "test", func(*firehose.Event) bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()

	before := repairState(t, s, acct.Did)
	if err := s.db.Client().Exec("ALTER TABLE event_records RENAME TO event_records_gone").Error; err != nil {
		t.Fatal(err)
	}
	urepo, _ := s.getRepoActorByDid(ctx, acct.Did)
	if _, err := s.repoman.applyWrites(ctx, urepo.Repo, []Op{{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("zafter"), Record: rmPostRecord("x")}}, nil, nil); err == nil {
		t.Fatal("write succeeded with the event store gone")
	}
	if err := s.db.Client().Exec("ALTER TABLE event_records_gone RENAME TO event_records").Error; err != nil {
		t.Fatal(err)
	}
	if after := repairState(t, s, acct.Did); after != before {
		t.Fatalf("a repair whose #sync failed changed the repo:\nbefore %s\nafter  %s", before, after)
	}
	noEvent(t, evts)
	if check, _ := headCheck(t, s, acct.Did); !check.UntrimmedRoot {
		t.Fatal("head was repaired without its #sync")
	}

	// Control: with the event store back, the same write repairs, and the
	// #sync row is stored.
	writeAfterRepair(t, s, acct.Did, leafMap(func() []repocore.Leaf { c, _ := headCheckAt(t, s, acct.Did, l.head); return c.Leaves }()))
	if types := eventTypesFor(t, s, acct.Did); len(types) != 3 || types[0] != "sync" || types[1] != "commit" {
		t.Fatalf("stored events %v, want sync, commit, commit", types)
	}

	// A write whose repair loses the head race stores neither the repair nor
	// its #sync, and begins anew. authorize runs after the repair is prepared and
	// before the write's transaction: another repair moves the head there.
	s2, acct2 := newRepairServer(t)
	untrimmedFixture(t, s2, acct2, 1, 1)
	_, stale := headCheck(t, s2, acct2.Did)
	evts2, cancel2, err := s2.evtman.Subscribe(ctx, "test", func(*firehose.Event) bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel2()
	winner, tries := "", 0
	authorize := func(string, string) error {
		if tries++; tries == 1 {
			_, rev, err := s2.repairRepoHead(ctx, *stale, repairOpts{})
			winner = rev
			return err
		}
		return nil
	}
	_, err = s2.repoman.applyWrites(ctx, *stale, []Op{{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("zafter"), Record: rmPostRecord("x")}}, nil, authorize)
	if err != nil || tries != 2 {
		t.Fatalf("write whose repair lost the race: %d tries, %v", tries, err)
	}
	select {
	case e := <-evts2:
		if e.RepoCommit == nil || e.RepoCommit.Since.ValOr("") != winner {
			t.Fatalf("the write doesn't build on the other repair, %s: %+v", winner, e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no event of the write")
	}
	noEvent(t, evts2)
}

// headCheckAt runs the lenient check on the tree of the commit head.
func headCheckAt(t *testing.T, s *Server, did string, head cid.Cid) (*repocore.TreeCheck, error) {
	t.Helper()
	bs := s.getBlockstore(context.Background(), did)
	commit, err := readRepoCommit(bs, toAtmos(t, head))
	if err != nil {
		return nil, err
	}
	return repocore.CheckTree(bs, commit.Data)
}

// TestRepairRefusesMissingNode: an untrimmed root whose tree lost a node is
// not repaired; repairing would silently drop the missing node's records.
func TestRepairRefusesMissingNode(t *testing.T) {
	s, acct := newRepairServer(t)
	untrimmedFixture(t, s, acct, 2, 40)
	check, _ := headCheck(t, s, acct.Did)
	if len(check.Nodes) < 3 {
		t.Fatalf("fixture has %d nodes", len(check.Nodes))
	}
	lost := check.Nodes[len(check.Nodes)-1]
	if err := s.db.Client().Exec("DELETE FROM blocks WHERE did = ? AND cid = ?", acct.Did, lost.Bytes()).Error; err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	evts, cancel, err := s.evtman.Subscribe(ctx, "test", func(*firehose.Event) bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	before := repairState(t, s, acct.Did)
	urepo, _ := s.getRepoActorByDid(ctx, acct.Did)
	if _, err := s.repoman.applyWrites(ctx, urepo.Repo, []Op{{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("zafter"), Record: rmPostRecord("x")}}, nil, nil); err == nil {
		t.Fatal("write on a tree with a missing node succeeded")
	}
	if after := repairState(t, s, acct.Did); after != before {
		t.Fatalf("refused repair changed the repo:\nbefore %s\nafter  %s", before, after)
	}
	noEvent(t, evts)
}

// TestRepairRefusesMisorderedTree: keys out of order make the tree's
// content ambiguous, so the repair refuses it (ErrUnrepairable).
func TestRepairRefusesMisorderedTree(t *testing.T) {
	s, acct := newRepairServer(t)
	l := newLegacyCocoon(t, s, acct)
	var ws []legacyWrite
	for i := range 12 {
		ws = append(ws, legacyWrite{path: fmt.Sprintf("app.bsky.feed.post/p%02d", i), record: post(fmt.Sprint(i))})
	}
	l.apply(ws...)
	// Swap the first two keys of a node, re-encoding prefixes so the node
	// itself is well formed.
	l.editNode(func(nd *imst.NodeData) bool {
		if len(nd.Entries) < 2 {
			return false
		}
		var keys [][]byte
		var prev []byte
		for _, e := range nd.Entries {
			k := append(append([]byte(nil), prev[:e.PrefixLen]...), e.KeySuffix...)
			keys, prev = append(keys, k), k
		}
		keys[0], keys[1] = keys[1], keys[0]
		prev = nil
		for i := range nd.Entries {
			p := 0
			for p < len(prev) && p < len(keys[i]) && prev[p] == keys[i][p] {
				p++
			}
			nd.Entries[i].PrefixLen, nd.Entries[i].KeySuffix = int64(p), keys[i][p:]
			prev = keys[i]
		}
		return true
	})
	check, _ := headCheck(t, s, acct.Did)
	if !check.Misordered {
		t.Fatalf("fixture not misordered: %v", check.Problems())
	}
	ctx := context.Background()
	before := repairState(t, s, acct.Did)
	urepo, _ := s.getRepoActorByDid(ctx, acct.Did)
	_, err := s.repoman.applyWrites(ctx, urepo.Repo, []Op{{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("zafter"), Record: rmPostRecord("x")}}, nil, nil)
	if !errors.Is(err, repocore.ErrUnrepairable) {
		t.Fatalf("write on a misordered tree: %v, want ErrUnrepairable", err)
	}
	if after := repairState(t, s, acct.Did); after != before {
		t.Fatalf("refused repair changed the repo:\nbefore %s\nafter  %s", before, after)
	}
}

// TestRecommitLeavesDropsToServer: the offline recommit migration has no
// S3 delete queue, so it refuses a repair that drops records (their blobs
// could be orphaned in S3); the running PDS repairs on the next write.
func TestRecommitLeavesDropsToServer(t *testing.T) {
	s, acct := newRepairServer(t)
	l := newLegacyCocoon(t, s, acct)
	l.apply(legacyWrite{path: "bad coll/k1", record: post("bad")}, legacyWrite{path: "app.bsky.feed.post/k1", record: post("good")})
	ctx := context.Background()
	if err := s.db.Exec(ctx, "UPDATE repos SET rev = ? WHERE did = ?", nil, badRev, acct.Did).Error; err != nil {
		t.Fatal(err)
	}
	before := repairState(t, s, acct.Did)
	results, err := RunRecommitMigration(ctx, s.db.Client(), RecommitOptions{Dids: []string{acct.Did}})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || !errors.Is(results[0].Err, errRepairNeedsServer) {
		t.Fatalf("recommit: %+v, want errRepairNeedsServer", results)
	}
	if after := repairState(t, s, acct.Did); after != before {
		t.Fatalf("refused offline repair changed the repo:\nbefore %s\nafter  %s", before, after)
	}
	// The running server repairs it on the next write, with a valid rev.
	mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("k2"), Record: rmPostRecord("x")})
	check, repo := headCheck(t, s, acct.Did)
	if check.NeedsRepair() || !isValidRev(repo.Rev) || len(check.Leaves) != 2 {
		t.Fatalf("after write: problems %v rev %s leaves %v", check.Problems(), repo.Rev, check.Leaves)
	}
}

// TestDeleteLegacyNonNSIDCollection: older cocoon accepted collections that
// are valid MST key parts but not NSIDs. atmos loads those trees (no
// repair), and the records stay deletable; they cannot be created again.
func TestDeleteLegacyNonNSIDCollection(t *testing.T) {
	s, acct := newRepairServer(t)
	l := newLegacyCocoon(t, s, acct)
	l.apply(
		legacyWrite{path: "foo/k1", record: post("a")},
		legacyWrite{path: "a_b/k1", record: post("b")},
		legacyWrite{path: "app.bsky/k1", record: post("c")},
		legacyWrite{path: "app.bsky.feed.post/k1", record: post("d")},
	)
	if check, _ := headCheck(t, s, acct.Did); check.NeedsRepair() {
		t.Fatalf("fixture needs repair: %v", check.Problems())
	}
	call := func(body string) (int, string) {
		c, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.repo.applyWrites", body, nil)
		c.Set("repo", mustRepoActor(t, s, acct.Did))
		c.Set("credentialKind", credentialLegacyAccess)
		if err := s.handleApplyWrites(c); err != nil {
			c.Error(err)
		}
		return rec.Code, rec.Body.String()
	}
	del := func(coll, rkey string) string {
		return fmt.Sprintf(`{"repo":%q,"writes":[{"$type":"com.atproto.repo.applyWrites#delete","collection":%q,"rkey":%q}]}`, acct.Did, coll, rkey)
	}
	if code, body := call(del("foo", "k1")); code != 200 {
		t.Fatalf("delete foo/k1: %d %s", code, body)
	}
	if code, body := call(del("a_b", "k1")); code != 200 {
		t.Fatalf("delete a_b/k1: %d %s", code, body)
	}
	mustApply(t, s, acct.Did, Op{Type: OpTypeDelete, Collection: "app.bsky", Rkey: strPtr("k1")})
	r, err := s.openTestRepo(t, acct.Did, currentRoot(t, s, acct.Did))
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(sortedKeys(func() map[string]cbor.CID {
		m := map[string]cbor.CID{}
		for k, v := range treeLeaves(t, r) {
			m[k] = toAtmos(t, v)
		}
		return m
	}())); got != "[app.bsky.feed.post/k1]" {
		t.Fatalf("leaves after deletes: %s", got)
	}
	var n int64
	s.db.Client().Model(&models.Record{}).Where("did = ?", acct.Did).Count(&n)
	if n != 1 {
		t.Fatalf("%d records rows after deletes, want 1", n)
	}

	// Creating in such a collection is refused with a 400.
	create := fmt.Sprintf(`{"repo":%q,"writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"foo","rkey":"k2","value":{"$type":"foo"}}]}`, acct.Did)
	if code, body := call(create); code != 400 || !strings.Contains(body, "InvalidRequest") {
		t.Fatalf("create foo/k2: %d %s", code, body)
	}
	// A delete whose key is not a valid MST key is a 400, not a 500.
	for _, bad := range [][2]string{{"bad coll", "k1"}, {"foo", "a b"}, {"foo", ""}} {
		if code, body := call(del(bad[0], bad[1])); code != 400 || !strings.Contains(body, "InvalidRequest") {
			t.Fatalf("delete %q/%q: %d %s", bad[0], bad[1], code, body)
		}
	}
}
