package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	atp "github.com/bluesky-social/indigo/atproto/repo"
	imst "github.com/bluesky-social/indigo/atproto/repo/mst"
	"github.com/bluesky-social/indigo/events"
	"github.com/haileyok/cocoon/internal/atmoscompat/legacyrepo"
	"github.com/haileyok/cocoon/internal/ipfscompat"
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
// frozen legacy code (internal/atmoscompat/legacyrepo) writes the database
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
	c, err := ipfscompat.FromIPFS(blk.Cid())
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
	head, commit, err := legacyrepo.Genesis(ctx, l.db, acct.Did, acct.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	if l.r, err = legacyrepo.OpenRepo(ctx, l.db, head, acct.Did); err != nil {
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
	var lw []legacyrepo.Write
	var entries []models.Record
	for _, w := range writes {
		nsid, rkey, _ := strings.Cut(w.path, "/")
		if w.record == nil {
			lw = append(lw, legacyrepo.Write{Path: w.path})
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
		lw = append(lw, legacyrepo.Write{Path: w.path, Record: b})
		entries = append(entries, models.Record{Did: l.did, CreatedAt: time.Now().Format(time.RFC3339Nano), Nsid: nsid, Rkey: rkey, Cid: cbor.ComputeCID(cbor.CodecDagCBOR, b).String(), Value: b})
	}
	res, err := legacyrepo.Apply(ctx, l.db, l.r, l.head, lw, l.key)
	if err != nil {
		l.t.Fatalf("legacy apply: %v", err)
	}
	if err := legacyrepo.Persist(ctx, l.db, res); err != nil {
		l.t.Fatal(err)
	}
	if _, _, err := indexRecords(ctx, l.s.db, l.did, res.Signed.Rev, entries); err != nil {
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
func nextEvent(t *testing.T, evts <-chan *events.XRPCStreamEvent) *events.XRPCStreamEvent {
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
	evts, cancel, err := s.evtman.Subscribe(ctx, "test", func(*events.XRPCStreamEvent) bool { return true }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()

	mustApply(t, s, did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("zafter"), Record: rmPostRecord("after")})

	sync := nextEvent(t, evts)
	if sync.RepoSync == nil {
		t.Fatalf("first event after a repairing write: want #sync, got %+v", sync)
	}
	if sync.RepoSync.Did != did {
		t.Fatalf("#sync did = %s", sync.RepoSync.Did)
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
	if commit.RepoCommit.Since == nil || *commit.RepoCommit.Since != rc.Rev {
		t.Fatalf("#commit since = %v, want the repaired rev %s", commit.RepoCommit.Since, rc.Rev)
	}
	if commit.RepoCommit.PrevData == nil || cid.Cid(*commit.RepoCommit.PrevData) != ipfscompat.ToIPFS(rc.Data) {
		t.Fatalf("#commit prevData = %v, want the repaired tree %s", commit.RepoCommit.PrevData, rc.Data)
	}
	if _, err := atp.VerifyCommitMessage(ctx, commit.RepoCommit); err != nil {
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
		if final[k] != ipfscompat.ToIPFS(v) {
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

	// Shorten one entry's prefix by a byte, re-encode its ancestors and
	// commit the result, as an import of such a CAR stored it.
	ctx := context.Background()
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
		changed := false
		var prev []byte
		for i, e := range nd.Entries {
			key := append(append([]byte(nil), prev[:e.PrefixLen]...), e.KeySuffix...)
			if !changed && i > 0 && e.PrefixLen > 0 {
				nd.Entries[i].PrefixLen--
				nd.Entries[i].KeySuffix = key[e.PrefixLen-1:]
				changed = true
			}
			prev = key
		}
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
	nc, ok := visit(*l.r.MST.Root.CID)
	if !ok {
		t.Fatal("no node to edit")
	}
	l.recommitData(nc)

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
		if !before[string(l.Value.Bytes())] || !blockExists(t, s, acct.Did, ipfscompat.ToIPFS(l.Value)) {
			t.Fatalf("dropped record block %s was deleted", l.Value)
		}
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
	head, rev, err := s.repairRepoHead(context.Background(), *repo)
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
	if _, _, err := s.repairRepoHead(context.Background(), *repo2); err == nil {
		t.Fatal("repaired a head that needs no repair")
	}
	if got := blockRows(t, s, acct.Did); len(got) != len(after) {
		t.Fatal("refused repair wrote blocks")
	}
	// A stale head (moved since read) loses the compare-and-swap.
	if _, _, err := s.repairRepoHead(context.Background(), *repo); !errors.Is(err, errRepairConflict) {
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
	evts, cancel, err := s.evtman.Subscribe(ctx, "test", func(*events.XRPCStreamEvent) bool { return true }, nil)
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
	if evt.RepoCommit.Since == nil || *evt.RepoCommit.Since != l.rev {
		t.Fatalf("since = %v, want the legacy rev %s (no repair commit in between)", evt.RepoCommit.Since, l.rev)
	}
	if cid.Cid(evt.RepoCommit.Commit) == before {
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
