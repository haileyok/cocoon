package atmoscompat

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand"
	"slices"
	"sort"
	"testing"

	comatproto "github.com/bluesky-social/indigo/api/atproto"
	irepo "github.com/bluesky-social/indigo/atproto/repo"
	imst "github.com/bluesky-social/indigo/atproto/repo/mst"
	lexutil "github.com/bluesky-social/indigo/lex/util"
	"github.com/haileyok/cocoon/compat/atmoscompat/legacyrepo"
	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/recording_blockstore"
	blocks "github.com/ipfs/go-block-format"
	"github.com/ipfs/go-cid"
	blockstore "github.com/ipfs/go-ipfs-blockstore"
	"github.com/jcalabro/atmos"
	acomatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/atmos/api/lextypes"
	acbor "github.com/jcalabro/atmos/cbor"
	acrypto "github.com/jcalabro/atmos/crypto"
	amst "github.com/jcalabro/atmos/mst"
	async "github.com/jcalabro/atmos/sync"
	"github.com/jcalabro/gt"
)

// Step 5 moved cocoon's repository code from indigo to atmos. These tests
// run the frozen pre-Step-5 code (legacyrepo) and the new repocore code on
// the same writes and compare what each computes.

const step5DID = "did:plc:abcdefghijklmnopqrstuvwx"

// memDB stands in for the blocks table on the atmos side.
type memDB map[acbor.CID][]byte

func (d memDB) GetBlock(c acbor.CID) ([]byte, error) {
	if b, ok := d[c]; ok {
		return b, nil
	}
	return nil, fmt.Errorf("%w: %s", amst.ErrBlockNotFound, c)
}

func (d memDB) PutBlock(c acbor.CID, b []byte) error {
	d[c] = b
	return nil
}

// stage is the read-only SqliteBlockstore applyWrites stages a batch in.
type stage struct {
	db      memDB
	inserts map[acbor.CID][]byte
}

func (s *stage) GetBlock(c acbor.CID) ([]byte, error) {
	if b, ok := s.inserts[c]; ok {
		return b, nil
	}
	return s.db.GetBlock(c)
}

func (s *stage) PutBlock(c acbor.CID, b []byte) error {
	s.inserts[c] = b
	return nil
}

// replaySigner signs with a signature taken from the legacy commit, and
// keeps the bytes it was asked to sign. A commit signed this way has the
// legacy commit's CID exactly when its unsigned bytes match.
type replaySigner struct {
	pub    acrypto.PublicKey
	sig    []byte
	signed []byte
}

func (r *replaySigner) PublicKey() acrypto.PublicKey { return r.pub }

func (r *replaySigner) HashAndSign(content []byte) ([]byte, error) {
	r.signed = append([]byte(nil), content...)
	return r.sig, nil
}

// newRepo is the atmos side's cached repository.
type newRepo struct {
	db     memDB
	tree   *amst.Tree
	commit acbor.CID
	data   acbor.CID
}

func (r *newRepo) reopen(t *testing.T) {
	t.Helper()
	c, err := repocore.ReadCommit(r.db, r.commit)
	if err != nil {
		t.Fatal(err)
	}
	r.tree = amst.LoadTree(r.db, c.Data)
	if err := r.tree.LoadAll(); err != nil {
		t.Fatal(err)
	}
	r.data = c.Data
}

type newResult struct {
	commit, data acbor.CID
	ops          []*repocore.Op
	removed      []acbor.CID
	car          []byte
	writeLog     []carutil.Block
	pathNodes    map[acbor.CID]bool // nodes the CAR carries only as op path nodes
	changedPath  map[acbor.CID]bool // the path nodes of ops that changed a key
	sideNodes    map[acbor.CID]bool // the path nodes of the keys next to the ops'
	written      map[acbor.CID]bool
	legacyCAR    []byte // the legacy firehose CAR for the same commit
}

// apply composes repocore the way server.applyWrites does.
func (r *newRepo) apply(writes []legacyrepo.Write, rev string, signer acrypto.PrivateKey) (*newResult, error) {
	rbs := recording_blockstore.New(&stage{db: r.db, inserts: map[acbor.CID][]byte{}})
	var ops []*repocore.Op
	for _, w := range writes {
		var val *acbor.CID
		if w.Record != nil {
			c := acbor.ComputeCID(acbor.CodecDagCBOR, w.Record)
			if err := rbs.PutBlock(c, w.Record); err != nil {
				return nil, err
			}
			val = &c
		}
		op, err := repocore.ApplyOp(r.tree, w.Path, val)
		if err != nil {
			return nil, err
		}
		ops = append(ops, op)
	}
	ops = repocore.NetOps(ops)
	commit, data, err := repocore.CommitTree(rbs, r.tree, step5DID, rev, signer)
	if err != nil {
		return nil, err
	}
	removed, err := repocore.RemovedBlocks(rbs, r.tree, nil, r.data, data, r.commit, commit, ops)
	if err != nil {
		return nil, err
	}
	car, err := repocore.CommitCAR(rbs, commit, data, ops, removed)
	if err != nil {
		return nil, err
	}
	res := &newResult{commit: commit, data: data, ops: ops, removed: removed, car: car,
		writeLog: rbs.GetWriteLog(), pathNodes: map[acbor.CID]bool{}, changedPath: map[acbor.CID]bool{}, sideNodes: map[acbor.CID]bool{}, written: map[acbor.CID]bool{}}
	for _, b := range res.writeLog {
		res.written[b.CID] = true
	}
	var keys []string
	if err := repocore.WalkNodes(rbs, data, nil, func(key string, _ acbor.CID) { keys = append(keys, key) }); err != nil {
		return nil, err
	}
	slices.Sort(keys)
	for _, op := range ops {
		at, _ := slices.BinarySearch(keys, op.Path)
		for _, key := range keys[max(at-1, 0):min(at+2, len(keys))] {
			path, _, err := repocore.PathNodes(rbs, data, key)
			if err != nil {
				return nil, err
			}
			for _, c := range path {
				res.sideNodes[c] = true
			}
		}
		path, _, err := repocore.PathNodes(rbs, data, op.Path)
		if err != nil {
			return nil, err
		}
		changed := op.IsCreate() || op.IsUpdate() || op.IsDelete()
		for _, c := range path {
			res.pathNodes[c] = true
			if changed {
				res.changedPath[c] = true
			}
		}
	}
	return res, nil
}

func (r *newRepo) persist(res *newResult) {
	for _, b := range res.writeLog {
		r.db[b.CID] = b.Data
	}
	for _, c := range res.removed {
		delete(r.db, c)
	}
	r.commit, r.data = res.commit, res.data
}

// step5Pair is one repository kept by both implementations.
type step5Pair struct {
	ctx      context.Context
	key      acrypto.PrivateKey
	keyBytes []byte
	ldb      blockstore.Blockstore
	lrepo    *irepo.Repo
	lroot    cid.Cid
	n        *newRepo
	// repairs counts legacy untrimmed roots the new side opened, repaired
	// and kept writing from (repairLegacyHead).
	repairs int
}

func newStep5Pair(t *testing.T) *step5Pair {
	t.Helper()
	ctx := context.Background()
	key, err := acrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	p := &step5Pair{ctx: ctx, key: key, keyBytes: key.Bytes(), ldb: legacyrepo.NewStore(), n: &newRepo{db: memDB{}}}
	lroot, lcommit, err := legacyrepo.Genesis(ctx, p.ldb, step5DID, p.keyBytes)
	if err != nil {
		t.Fatal(err)
	}
	signer := &replaySigner{pub: key.PublicKey(), sig: lcommit.Sig}
	p.n.tree = amst.NewTree(p.n.db)
	commit, data, err := repocore.CommitTree(p.n.db, p.n.tree, step5DID, lcommit.Rev, signer)
	if err != nil {
		t.Fatal(err)
	}
	p.n.commit, p.n.data = commit, data
	p.lroot = lroot
	p.lrepo, err = legacyrepo.OpenRepo(ctx, p.ldb, lroot, step5DID)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// batch applies writes on both sides and compares them. It returns the new
// side's result and the previous commit's data CID.
func (p *step5Pair) batch(t *testing.T, writes []legacyrepo.Write) (*newResult, acbor.CID, string) {
	t.Helper()
	prevData, prevRev := p.n.data, ""
	if c, err := repocore.ReadCommit(p.n.db, p.n.commit); err == nil {
		prevRev = c.Rev
	}
	lres, lerr := legacyrepo.Apply(p.ctx, p.ldb, p.lrepo, p.lroot, writes, p.keyBytes)
	var rev string
	var signer *replaySigner
	if lerr == nil {
		rev = lres.Signed.Rev
		signer = &replaySigner{pub: p.key.PublicKey(), sig: lres.Signed.Sig}
	} else {
		signer = &replaySigner{pub: p.key.PublicKey()}
		rev = atmos.NewTIDNow(0).String()
	}
	nres, nerr := p.n.apply(writes, rev, signer)
	if (lerr == nil) != (nerr == nil) {
		t.Fatalf("legacy err=%v, new err=%v for %v", lerr, nerr, writes)
	}
	if lerr != nil {
		// Both refused the batch; the cached trees may be half-mutated, so
		// both sides drop them, as withRepo does.
		p.reopen(t)
		return nil, prevData, prevRev
	}

	unsigned, err := lres.Signed.UnsignedBytes()
	if err != nil {
		t.Fatal(err)
	}
	if toA(lres.Signed.Data) != nres.data {
		p.checkIndigoUntrimmedRoot(t, lres, nres)
		p.repairLegacyHead(t, lres, nres)
		return nil, prevData, prevRev
	}
	if !bytes.Equal(unsigned, signer.signed) {
		t.Fatalf("unsigned commit bytes differ:\nlegacy %x\nnew    %x", unsigned, signer.signed)
	}
	if toA(lres.Commit) != nres.commit {
		t.Fatalf("commit CID: legacy %s, new %s", lres.Commit, nres.commit)
	}
	// Legacy listed every write's op; the new side lists one per path, its
	// net change across the batch.
	if got, want := opsString(nres.ops), opsString(repocore.NetOps(legacyOps(lres.Ops))); got != want {
		t.Fatalf("ops differ:\nlegacy %s\nnew    %s", want, got)
	}
	if got, want := cidSet(nres.removed), legacyCidSet(lres.Removed); !slices.Equal(got, want) {
		t.Fatalf("removedCids differ:\nlegacy %v\nnew    %v", want, got)
	}
	// Every block the legacy CAR carried is in the new one, except records
	// only legacy's per-write ops named (legacy carried the record of every
	// create and update and the prev of every delete, the new CAR those of
	// the creates and updates among the net ops) and blocks the commit
	// superseded (legacy carried every block it wrote). The new one may add
	// path nodes, and those of the keys on either side.
	car := carBlocks(t, nres.car)
	opRecords := func(ops []*repocore.Op, deleted bool) map[acbor.CID]bool {
		recs := map[acbor.CID]bool{}
		for _, op := range ops {
			switch {
			case op.IsCreate() || op.IsUpdate():
				recs[*op.Value] = true
			case op.IsDelete() && deleted:
				recs[*op.Prev] = true
			}
		}
		return recs
	}
	legacyRecs, newRecs := opRecords(legacyOps(lres.Ops), true), opRecords(nres.ops, false)
	// A skipped block must be none the new commit needs: the commit, a
	// path node, or a record a listed op names (newRecs, excluded below).
	needed := map[acbor.CID]bool{nres.commit: true}
	for c := range nres.pathNodes {
		needed[c] = true
	}
	for c, b := range lres.CARBlocks {
		if (legacyRecs[toA(c)] && !newRecs[toA(c)]) || (slices.Contains(nres.removed, toA(c)) && !newRecs[toA(c)]) {
			if needed[toA(c)] {
				t.Fatalf("legacy block %s skipped, but the new commit needs it", c)
			}
			if _, ok := car[toA(c)]; ok && !nres.written[toA(c)] {
				t.Fatalf("new firehose CAR carries %s, a record no net op writes", c)
			}
			continue
		}
		if nb, ok := car[toA(c)]; !ok || !bytes.Equal(nb, b) {
			t.Fatalf("new firehose CAR lacks legacy block %s", c)
		}
	}
	for c := range car {
		// atmos's WriteBlocks rewrites the empty tree's node every commit;
		// indigo wrote it only once. The CAR then carries it too.
		if nd, err := amst.DecodeNodeData(car[c]); err == nil && c == nres.data && len(nd.Entries) == 0 && !nd.Left.HasVal() {
			continue
		}
		if _, ok := lres.CARBlocks[toI(c)]; !ok && !nres.pathNodes[c] && !nres.sideNodes[c] && !newRecs[c] {
			t.Fatalf("new firehose CAR adds %s, which is not in an op's covering proof", c)
		}
	}

	if err := legacyrepo.Persist(p.ctx, p.ldb, lres); err != nil {
		t.Fatal(err)
	}
	p.n.persist(nres)
	p.lroot = lres.Commit
	hb, err := carutil.Header(nres.commit)
	if err != nil {
		t.Fatal(err)
	}
	lcar := bytes.NewBuffer(hb)
	for c, b := range lres.CARBlocks {
		if err := carutil.WriteBlock(lcar, c.Bytes(), b); err != nil {
			t.Fatal(err)
		}
	}
	nres.legacyCAR = lcar.Bytes()
	return nres, prevData, prevRev
}

// checkIndigoUntrimmedRoot pins the one MST difference the comparison
// finds. indigo's Remove keeps a root's height when its last entry goes:
// emptying a tree whose root was at height >= 1 leaves an entry-less root,
// and a later insert of a lower key (in the same batch or, since RepoMan
// kept the repo cached, a later one) hangs the new top node under it. That
// tree is not canonical: building the same keys afresh, in indigo or atmos,
// gives the trimmed root, which atmos's incremental tree computes. atmos
// refuses to load an entry-less root with a child.
func (p *step5Pair) checkIndigoUntrimmedRoot(t *testing.T, lres *legacyrepo.Result, nres *newResult) {
	t.Helper()
	lnode, ok := lres.WriteLog[lres.Signed.Data]
	if !ok {
		t.Fatalf("MST root: legacy %s, new %s, and legacy did not write its root", lres.Signed.Data, nres.data)
	}
	nd, err := amst.DecodeNodeData(lnode)
	if err != nil || len(nd.Entries) != 0 || !nd.Left.HasVal() {
		t.Fatalf("MST root: legacy %s, new %s, and the legacy root is not an entry-less node over a child", lres.Signed.Data, nres.data)
	}
	fresh := amst.NewTree(amst.NewMemBlockStore())
	ifresh := imst.NewEmptyTree()
	if err := p.n.tree.Walk(func(k string, v acbor.CID) error {
		if _, err := ifresh.Insert([]byte(k), toI(v)); err != nil {
			return err
		}
		return fresh.Insert(k, v)
	}); err != nil {
		t.Fatal(err)
	}
	ar, err := fresh.RootCID()
	if err != nil {
		t.Fatal(err)
	}
	ir, err := ifresh.RootCID()
	if err != nil {
		t.Fatal(err)
	}
	if ar != nres.data || toA(*ir) != nres.data {
		t.Fatalf("MST root: legacy %s, new %s, rebuilt atmos %s, rebuilt indigo %s", lres.Signed.Data, nres.data, ar, ir)
	}
}

// repairLegacyHead continues a pair after legacy wrote an untrimmed root,
// as production continues after the deploy: the legacy batch is persisted
// on both sides (that is the head the old cocoon left in the database), the
// new side fails to open it strictly, repairs it the way the server's
// repairRepoHead does, and both sides carry on from the repaired commit.
func (p *step5Pair) repairLegacyHead(t *testing.T, lres *legacyrepo.Result, nres *newResult) {
	t.Helper()
	if err := legacyrepo.Persist(p.ctx, p.ldb, lres); err != nil {
		t.Fatal(err)
	}
	for c, b := range lres.WriteLog {
		p.n.db[toA(c)] = b
	}
	for _, c := range lres.Removed {
		delete(p.n.db, toA(c))
	}
	p.compareStores(t)

	head := toA(lres.Signed.Data)
	if err := amst.LoadTree(p.n.db, head).LoadAll(); !errors.Is(err, amst.ErrInvalidTree) {
		t.Fatalf("atmos load of the legacy untrimmed head: %v, want ErrInvalidTree", err)
	}
	check, err := repocore.CheckTree(p.n.db, head)
	if err != nil {
		t.Fatal(err)
	}
	if !check.UntrimmedRoot || check.NonMaximalPrefix || len(check.InvalidKeys) > 0 || check.Repairable() != nil {
		t.Fatalf("legacy head problems: %v", check.Problems())
	}
	keep, drop := check.Split()
	if len(drop) != 0 {
		t.Fatalf("repair would drop %d leaves", len(drop))
	}
	rbs := recording_blockstore.New(&stage{db: p.n.db, inserts: map[acbor.CID][]byte{}})
	tree, err := repocore.RebuildTree(rbs, keep)
	if err != nil {
		t.Fatal(err)
	}
	rev := repocore.ClockFor(lres.Signed.Rev).Next().String()
	commit, data, err := repocore.CommitTree(rbs, tree, step5DID, rev, p.key)
	if err != nil {
		t.Fatal(err)
	}
	// The repair is the tree atmos built incrementally from the same writes.
	if data != nres.data {
		t.Fatalf("repaired tree %s, atmos's incremental tree %s", data, nres.data)
	}
	for _, b := range rbs.GetWriteLog() {
		p.n.db[b.CID] = b.Data
		blk, err := blocks.NewBlockWithCid(b.Data, toI(b.CID))
		if err != nil {
			t.Fatal(err)
		}
		if err := p.ldb.Put(p.ctx, blk); err != nil {
			t.Fatal(err)
		}
	}
	p.n.commit = commit
	p.lroot = toI(commit)
	p.reopen(t)
	if fmt.Sprint(treeLeafList(t, p.n.tree)) != fmt.Sprint(keep) {
		t.Fatal("repaired tree does not hold the legacy leaves")
	}
	p.compareStores(t)
	p.repairs++
}

func treeLeafList(t *testing.T, tree *amst.Tree) []repocore.Leaf {
	t.Helper()
	var out []repocore.Leaf
	if err := tree.Walk(func(k string, v acbor.CID) error {
		out = append(out, repocore.Leaf{Key: k, Value: v})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// compareStores requires both block stores to hold the same blocks: what
// each side persisted and deleted adds up to the same state.
func (p *step5Pair) compareStores(t *testing.T) {
	t.Helper()
	keys, err := p.ldb.AllKeysChan(p.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var lset, nset []string
	for c := range keys {
		lset = append(lset, toA(cid.NewCidV1(cid.DagCBOR, c.Hash())).String())
	}
	for c := range p.n.db {
		nset = append(nset, c.String())
	}
	sort.Strings(lset)
	sort.Strings(nset)
	if !slices.Equal(lset, nset) {
		t.Fatalf("stores differ: legacy %d blocks, new %d", len(lset), len(nset))
	}
}

func (p *step5Pair) reopen(t *testing.T) {
	t.Helper()
	var err error
	p.lrepo, err = legacyrepo.OpenRepo(p.ctx, p.ldb, p.lroot, step5DID)
	if err != nil {
		t.Fatal(err)
	}
	p.n.reopen(t)
}

func opsString(ops []*repocore.Op) string {
	var b bytes.Buffer
	for _, op := range ops {
		fmt.Fprintf(&b, "%s:%s:%s:%v%v%v;", op.Path, optCID(op.Value), optCID(op.Prev), op.IsCreate(), op.IsUpdate(), op.IsDelete())
	}
	return b.String()
}

func legacyOpsString(ops []*irepo.Operation) string {
	return opsString(legacyOps(ops))
}

func legacyOps(ops []*irepo.Operation) []*repocore.Op {
	out := make([]*repocore.Op, 0, len(ops))
	for _, op := range ops {
		var v, pr *acbor.CID
		if op.Value != nil {
			c := toA(*op.Value)
			v = &c
		}
		if op.Prev != nil {
			c := toA(*op.Prev)
			pr = &c
		}
		out = append(out, &repocore.Op{Path: op.Path, Value: v, Prev: pr})
	}
	return out
}

func optCID(c *acbor.CID) string {
	if c == nil {
		return "-"
	}
	return c.String()
}

func cidSet(cs []acbor.CID) []string {
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		out = append(out, c.String())
	}
	sort.Strings(out)
	return slices.Compact(out)
}

func legacyCidSet(cs []cid.Cid) []string {
	out := make([]string, 0, len(cs))
	for _, c := range cs {
		out = append(out, toA(c).String())
	}
	sort.Strings(out)
	return slices.Compact(out)
}

func carBlocks(t *testing.T, car []byte) map[acbor.CID][]byte {
	t.Helper()
	cr, err := carutil.NewReader(bytes.NewReader(car))
	if err != nil {
		t.Fatal(err)
	}
	out := map[acbor.CID][]byte{}
	for {
		b, err := cr.Next()
		if err != nil {
			break
		}
		out[b.CID] = b.Data
	}
	return out
}

func step5Record(r *rand.Rand) []byte {
	b, err := acbor.Marshal(map[string]any{"$type": "app.bsky.feed.post", "text": fmt.Sprint(r.Intn(40))})
	if err != nil {
		panic(err)
	}
	return b
}

// step5Batch draws a batch over the live keys: creates, updates (some to
// the same record, so the same CID), deletes, deletes of missing keys, and
// create-then-delete of one path. deleteBias in [0,1) skews to deletes.
func step5Batch(r *rand.Rand, live map[string][]byte, deleteBias float64) []legacyrepo.Write {
	var keys []string
	for k := range live {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	newKey := func() string {
		coll := []string{"app.bsky.feed.post", "app.bsky.feed.like", "app.bsky.graph.follow"}[r.Intn(3)]
		return coll + "/" + atmos.NewTID(r.Int63n(1<<40)+1, uint(r.Intn(1024))).String()
	}
	var writes []legacyrepo.Write
	for range 1 + r.Intn(8) {
		switch x := r.Float64(); {
		case x < deleteBias && len(keys) > 0:
			writes = append(writes, legacyrepo.Write{Path: keys[r.Intn(len(keys))]})
		case x < deleteBias+0.05:
			writes = append(writes, legacyrepo.Write{Path: newKey()}) // missing key
		case x < deleteBias+0.15 && len(keys) > 0:
			k := keys[r.Intn(len(keys))]
			writes = append(writes, legacyrepo.Write{Path: k, Record: live[k]}) // same CID
		case x < deleteBias+0.25:
			k := newKey()
			writes = append(writes, legacyrepo.Write{Path: k, Record: step5Record(r)}, legacyrepo.Write{Path: k})
		case x < deleteBias+0.45 && len(keys) > 0:
			writes = append(writes, legacyrepo.Write{Path: keys[r.Intn(len(keys))], Record: step5Record(r)})
		default:
			writes = append(writes, legacyrepo.Write{Path: newKey(), Record: step5Record(r)})
		}
	}
	for _, w := range writes {
		if w.Record == nil {
			delete(live, w.Path)
		} else {
			live[w.Path] = w.Record
		}
	}
	return writes
}

// commitMessages builds the #commit event server.applyWrites emits, in
// indigo's and atmos's types.
func commitMessages(res *newResult, car []byte, prevData acbor.CID, rev, since string) (*comatproto.SyncSubscribeRepos_Commit, *acomatproto.SyncSubscribeRepos_Commit) {
	var ops []*comatproto.SyncSubscribeRepos_RepoOp
	var aops []acomatproto.SyncSubscribeRepos_RepoOp
	link := func(c acbor.CID) *lexutil.LexLink { l := lexutil.LexLink(toI(c)); return &l }
	alink := func(c acbor.CID) gt.Option[lextypes.LexCIDLink] {
		return gt.Some(lextypes.LexCIDLink{Link: c.String()})
	}
	for _, op := range res.ops {
		switch {
		case op.IsCreate() || op.IsUpdate():
			action := "create"
			o := &comatproto.SyncSubscribeRepos_RepoOp{Path: op.Path, Cid: link(*op.Value)}
			ao := acomatproto.SyncSubscribeRepos_RepoOp{Path: op.Path, CID: alink(*op.Value)}
			if op.IsUpdate() {
				action = "update"
				o.Prev = link(*op.Prev)
				ao.Prev = alink(*op.Prev)
			}
			o.Action, ao.Action = action, action
			ops, aops = append(ops, o), append(aops, ao)
		case op.IsDelete():
			ops = append(ops, &comatproto.SyncSubscribeRepos_RepoOp{Action: "delete", Path: op.Path, Prev: link(*op.Prev)})
			aops = append(aops, acomatproto.SyncSubscribeRepos_RepoOp{Action: "delete", Path: op.Path, Prev: alink(*op.Prev)})
		}
	}
	now := "2026-12-15T00:00:00.000Z"
	msg := &comatproto.SyncSubscribeRepos_Commit{Repo: step5DID, Rev: rev, Since: &since, Time: now,
		Commit: *link(res.commit), PrevData: link(prevData), Blocks: car, Blobs: []lexutil.LexLink{}, Ops: ops}
	amsg := &acomatproto.SyncSubscribeRepos_Commit{Repo: step5DID, Rev: rev, Since: gt.Some(since), Time: now,
		Commit: lextypes.LexCIDLink{Link: res.commit.String()}, PrevData: alink(prevData), Blocks: car, Ops: aops}
	return msg, amsg
}

// verifyCommit checks a #commit with indigo's VerifyCommitMessage and
// atmos's InvertCommit against prevData.
func verifyCommit(ctx context.Context, res *newResult, car []byte, prevData acbor.CID, rev, since string) error {
	msg, amsg := commitMessages(res, car, prevData, rev, since)
	if _, err := irepo.VerifyCommitMessage(ctx, msg); err != nil {
		return fmt.Errorf("indigo: %w", err)
	}
	inv, err := async.InvertCommit(amsg)
	if err != nil {
		return fmt.Errorf("atmos: %w", err)
	}
	if inv != prevData {
		return fmt.Errorf("atmos inverted root %s != prevData %s", inv, prevData)
	}
	return nil
}

// dropBlocks returns car without the blocks drop holds.
func dropBlocks(t *testing.T, car []byte, root acbor.CID, drop func(acbor.CID) bool) []byte {
	t.Helper()
	cr, err := carutil.NewReader(bytes.NewReader(car))
	if err != nil {
		t.Fatal(err)
	}
	hb, err := carutil.Header(root)
	if err != nil {
		t.Fatal(err)
	}
	out := bytes.NewBuffer(hb)
	for {
		b, err := cr.Next()
		if err != nil {
			break
		}
		if !drop(b.CID) {
			if err := carutil.WriteBlock(out, b.CID.Bytes(), b.Data); err != nil {
				t.Fatal(err)
			}
		}
	}
	return out.Bytes()
}

// Tests 1 and 2: random batches, through the legacy code and the new
// repocore composition of applyWrites, on one repository per run. Phases
// grow the repo, then delete most of it so nodes merge. What is checked:
//
//   - every batch: both refuse it or neither; same MST root, unsigned
//     commit bytes, commit CID, ops and removedCids; the new firehose CAR
//     has every block the legacy one had, plus only the ops' covering proofs; and both
//     block stores hold the same blocks afterwards;
//   - when legacy writes an untrimmed root (the one pinned difference), the
//     new side opens that head, repairs it and both keep writing from the
//     repaired commit (repairLegacyHead);
//   - every commit: the #commit verifies with indigo and inverts to
//     prevData with atmos;
//   - commits writing distinct paths with at least one change: the legacy
//     CAR verifies too (parity);
//   - commits writing one path twice, or changing nothing, are counted:
//     legacy listed a path twice (which neither verifier accepts) or sent a
//     CAR without the tree's root, so they have no parity.
//
// Negative controls: dropping the path nodes from the CAR must break every
// verified commit, and dropping only the ones the commit did not write, on
// the paths of ops that changed a key, must break every commit that has
// such nodes.
func TestStep5WritesMatchLegacy(t *testing.T) {
	r := rand.New(rand.NewSource(5))
	runs := trials(6, testing.Short())
	var commits, legacyBad, repairs, afterRepair, dupBatches, emptyBatches, extraCommits, extraNodes, dropAllBad, dropExtraBad, withOps int
	for run := range runs {
		p := newStep5Pair(t)
		live := map[string][]byte{}
		for i := range trials(160, testing.Short()) {
			bias := 0.1
			if i > 80 {
				bias = 0.6 // delete-heavy: merges
			}
			writes := step5Batch(r, live, bias)
			res, prevData, since := p.batch(t, writes)
			if res == nil {
				continue
			}
			commits++
			var extra int
			for c := range res.changedPath {
				if !res.written[c] {
					extra++
				}
			}
			rev, err := repocore.ReadCommit(p.n.db, res.commit)
			if err != nil {
				t.Fatal(err)
			}
			if err := verifyCommit(p.ctx, res, res.car, prevData, rev.Rev, since); err != nil {
				t.Fatalf("run %d batch %d: %v (writes %v)", run, i, err, writes)
			}
			if p.repairs > 0 {
				afterRepair++
			}
			switch {
			case writesPathTwice(writes):
				dupBatches++
			case !slices.ContainsFunc(res.ops, func(op *repocore.Op) bool { return op.IsCreate() || op.IsUpdate() || op.IsDelete() }):
				emptyBatches++
			default:
				// The legacy CAR verified too: indigo rewrote every path
				// node, so its CAR carried them.
				if verifyCommit(p.ctx, res, res.legacyCAR, prevData, rev.Rev, since) != nil {
					legacyBad++
				}
			}
			withOps++
			if verifyCommit(p.ctx, res, dropBlocks(t, res.car, res.commit, func(c acbor.CID) bool { return res.pathNodes[c] }), prevData, rev.Rev, since) != nil {
				dropAllBad++
			}
			if extra > 0 {
				extraCommits++
				extraNodes += extra
				if verifyCommit(p.ctx, res, dropBlocks(t, res.car, res.commit, func(c acbor.CID) bool { return res.changedPath[c] && !res.written[c] }), prevData, rev.Rev, since) != nil {
					dropExtraBad++
				}
			}
			if r.Intn(4) == 0 {
				p.reopen(t)
			}
			p.compareStores(t)
		}
		repairs += p.repairs
	}
	t.Logf("%d commits; %d legacy untrimmed roots repaired, %d verified commits after a repair; %d writing one path twice, %d with no ops; %d verified commits; %d carried path nodes the commit did not write (%d nodes); dropping every path node broke %d; dropping only the unwritten ones broke %d; the legacy CAR failed verification for %d",
		commits, repairs, afterRepair, dupBatches, emptyBatches, withOps, extraCommits, extraNodes, dropAllBad, dropExtraBad, legacyBad)
	switch {
	case commits == 0 || withOps == 0:
		t.Fatal("no commits verified")
	case legacyBad != 0:
		t.Fatalf("the legacy CAR failed verification for %d commits", legacyBad)
	case dropAllBad != withOps:
		t.Fatalf("negative control: dropping path nodes broke only %d of %d commits", dropAllBad, withOps)
	case dropExtraBad != extraCommits:
		t.Fatalf("negative control: dropping unwritten path nodes broke only %d of %d commits", dropExtraBad, extraCommits)
	case dupBatches == 0 || emptyBatches == 0:
		t.Fatalf("generator too weak: %d batches writing one path twice, %d changing nothing", dupBatches, emptyBatches)
	}
	// The fixed seed reaches the untrimmed root and keeps writing after
	// the repair; if it stops doing so, the repair path is untested here.
	if !testing.Short() && (repairs == 0 || afterRepair == 0) {
		t.Fatalf("no legacy untrimmed root repaired (%d) or no commit after one (%d)", repairs, afterRepair)
	}
}

func writesPathTwice(writes []legacyrepo.Write) bool {
	seen := map[string]bool{}
	for _, w := range writes {
		if seen[w.Path] {
			return true
		}
		seen[w.Path] = true
	}
	return false
}

// indigo's ApplyOp rules, error for error: empty and over-long keys fail,
// a same-CID write and a delete of a missing key are not ops.
func TestStep5ApplyOpRules(t *testing.T) {
	val := dagCID([]byte("v"))
	av := toA(val)
	for _, key := range []string{"", string(bytes.Repeat([]byte("a"), 1025))} {
		itree := imst.NewEmptyTree()
		atree := amst.NewTree(amst.NewMemBlockStore())
		_, ierr := irepo.ApplyOp(&itree, key, &val)
		_, aerr := repocore.ApplyOp(atree, key, &av)
		if ierr == nil || aerr == nil || ierr.Error() != aerr.Error() {
			t.Fatalf("key of %d bytes: indigo %v, new %v", len(key), ierr, aerr)
		}
	}
	// Allowed strictness: atmos's Insert also checks the key's characters
	// and shape (one slash). indigo inserted any key of valid length, so
	// applyWrites, which does not check a write's collection, could put a
	// key in the tree that atmos and the reference implementation refuse to
	// load. Such a write now fails instead.
	for _, key := range []string{"bad coll/3lmbbsbe4m2aa", "noslash", "a/b/c"} {
		itree := imst.NewEmptyTree()
		atree := amst.NewTree(amst.NewMemBlockStore())
		_, ierr := irepo.ApplyOp(&itree, key, &val)
		_, aerr := repocore.ApplyOp(atree, key, &av)
		if ierr != nil || aerr == nil {
			t.Fatalf("%q: pinned strictness changed: indigo %v, new %v", key, ierr, aerr)
		}
	}
	// Same-CID writes and deletes of absent keys are not operations.
	itree := imst.NewEmptyTree()
	atree := amst.NewTree(amst.NewMemBlockStore())
	k := "app.bsky.feed.post/3lmbbsbe4m2aa"
	for _, step := range []*cid.Cid{&val, &val, nil, nil} {
		var a *acbor.CID
		if step != nil {
			a = &av
		}
		iop, ierr := irepo.ApplyOp(&itree, k, step)
		aop, aerr := repocore.ApplyOp(atree, k, a)
		if ierr != nil || aerr != nil {
			t.Fatal(ierr, aerr)
		}
		if got, want := opsString([]*repocore.Op{aop}), legacyOpsString([]*irepo.Operation{iop}); got != want {
			t.Fatalf("op %s, want %s", got, want)
		}
	}
}

// Test 3: genesis gives the same empty-tree data CID and commit bytes.
func TestStep5GenesisMatchesLegacy(t *testing.T) {
	for range 5 {
		p := newStep5Pair(t)
		lb, err := p.ldb.Get(p.ctx, p.lroot)
		if err != nil {
			t.Fatal(err)
		}
		nb, err := p.n.db.GetBlock(p.n.commit)
		if err != nil {
			t.Fatal(err)
		}
		if toA(p.lroot) != p.n.commit || !bytes.Equal(lb.RawData(), nb) {
			t.Fatalf("genesis commit differs:\nlegacy %s %x\nnew    %s %x", p.lroot, lb.RawData(), p.n.commit, nb)
		}
		var lcommit irepo.Commit
		if err := lcommit.UnmarshalCBOR(bytes.NewReader(lb.RawData())); err != nil {
			t.Fatal(err)
		}
		if toA(lcommit.Data) != p.n.data {
			t.Fatalf("empty tree: legacy %s, new %s", lcommit.Data, p.n.data)
		}
		if len(p.n.db) != 2 {
			t.Fatalf("genesis wrote %d blocks, want the empty node and the commit", len(p.n.db))
		}
	}
}

// Test 4: a getRecord proof has the same blocks as the legacy proof, and
// atmos finds the record in it. Missing keys fail on both sides.
func TestStep5RecordProofMatchesLegacy(t *testing.T) {
	r := rand.New(rand.NewSource(4))
	p := newStep5Pair(t)
	live := map[string][]byte{}
	for range trials(60, testing.Short()) {
		p.batch(t, step5Batch(r, live, 0.1))
		if p.repairs > 0 {
			t.Fatal("legacy wrote an untrimmed root; pick another seed")
		}
	}
	lrepo, err := legacyrepo.OpenRepo(p.ctx, p.ldb, p.lroot, step5DID)
	if err != nil {
		t.Fatal(err)
	}
	keys := []string{"app.bsky.feed.post/" + atmos.NewTID(1, 0).String(), "zzz.missing/key"}
	for k := range live {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		lproof, lerr := legacyrepo.RecordProof(p.ctx, p.ldb, lrepo, p.lroot, k)
		nproof, nerr := repocore.ProofBlocks(p.n.db, p.n.commit, k)
		if (lerr == nil) != (nerr == nil) {
			t.Fatalf("%s: legacy %v, new %v", k, lerr, nerr)
		}
		if lerr != nil {
			if !errors.Is(nerr, repocore.ErrRecordNotFound) || lerr.Error() != nerr.Error() {
				t.Fatalf("%s: legacy %q, new %q", k, lerr, nerr)
			}
			continue
		}
		var lset, nset []string
		for _, b := range lproof {
			lset = append(lset, toA(b.Cid()).String())
		}
		for _, b := range nproof {
			nset = append(nset, b.CID.String())
		}
		if !slices.Equal(lset, nset) {
			t.Fatalf("%s: proof blocks differ:\nlegacy %v\nnew    %v", k, lset, nset)
		}
		// The proof loads in atmos and proves the record.
		var car bytes.Buffer
		hb, _ := carutil.Header(p.n.commit)
		car.Write(hb)
		for _, b := range nproof {
			if err := carutil.WriteBlock(&car, b.CID.Bytes(), b.Data); err != nil {
				t.Fatal(err)
			}
		}
		store := amst.NewMemBlockStore()
		for c, b := range carBlocks(t, car.Bytes()) {
			_ = store.PutBlock(c, b)
		}
		commit, err := repocore.ReadCommit(store, p.n.commit)
		if err != nil {
			t.Fatal(err)
		}
		got, err := amst.LoadTree(store, commit.Data).Get(k)
		if err != nil || got == nil || *got != acbor.ComputeCID(acbor.CodecDagCBOR, live[k]) {
			t.Fatalf("%s: atmos read %v, %v from the proof", k, got, err)
		}
	}
}

// Test 6: GC finds the same live set as the legacy GC, and so frees the
// same blocks, on a store that kept every superseded block.
func TestStep5GCMatchesLegacy(t *testing.T) {
	r := rand.New(rand.NewSource(6))
	p := newStep5Pair(t)
	live := map[string][]byte{}
	// Keep a copy of every block either side ever wrote: the garbage an
	// older cocoon left behind.
	lall := legacyrepo.NewStore()
	nall := memDB{}
	copyAll := func() {
		keys, err := p.ldb.AllKeysChan(p.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for c := range keys {
			c = cid.NewCidV1(cid.DagCBOR, c.Hash())
			b, err := p.ldb.Get(p.ctx, c)
			if err != nil {
				t.Fatal(err)
			}
			if err := lall.Put(p.ctx, b); err != nil {
				t.Fatal(err)
			}
		}
		for c, b := range p.n.db {
			nall[c] = b
		}
	}
	copyAll()
	for range trials(80, testing.Short()) {
		p.batch(t, step5Batch(r, live, 0.15))
		if p.repairs > 0 {
			t.Fatal("legacy wrote an untrimmed root; pick another seed")
		}
		copyAll()
	}
	llive, err := legacyrepo.Live(p.ctx, lall, p.lroot, step5DID)
	if err != nil {
		t.Fatal(err)
	}
	nlive, err := repocore.Reachable(nall, p.n.commit)
	if err != nil {
		t.Fatal(err)
	}
	var lset, nset, lfree, nfree []string
	for c := range llive {
		lset = append(lset, toA(c).String())
	}
	for c := range nlive {
		nset = append(nset, c.String())
	}
	sort.Strings(lset)
	sort.Strings(nset)
	if !slices.Equal(lset, nset) {
		t.Fatalf("live sets differ: legacy %d, new %d", len(lset), len(nset))
	}
	for c := range nall {
		if !nlive[c] {
			nfree = append(nfree, c.String())
		}
		if _, ok := llive[toI(c)]; !ok {
			lfree = append(lfree, c.String())
		}
	}
	sort.Strings(lfree)
	sort.Strings(nfree)
	if !slices.Equal(lfree, nfree) || len(nfree) == 0 {
		t.Fatalf("freed sets differ or are empty: legacy %d, new %d", len(lfree), len(nfree))
	}
	t.Logf("%d live, %d freed", len(nset), len(nfree))
}

// importSource is a repository CAR built with the legacy (indigo) code,
// split into parts a test can mutate.
type importSource struct {
	key    acrypto.PrivateKey
	root   cid.Cid
	blocks map[cid.Cid][]byte
}

func buildImportSource(t *testing.T, r *rand.Rand, extraPaths ...string) *importSource {
	t.Helper()
	ctx := context.Background()
	key, err := acrypto.GenerateK256()
	if err != nil {
		t.Fatal(err)
	}
	db := legacyrepo.NewStore()
	root, _, err := legacyrepo.Genesis(ctx, db, step5DID, key.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	repo, err := legacyrepo.OpenRepo(ctx, db, root, step5DID)
	if err != nil {
		t.Fatal(err)
	}
	live := map[string][]byte{}
	for i := range 6 {
		writes := step5Batch(r, live, 0)
		if i == 5 {
			for _, p := range extraPaths {
				writes = append(writes, legacyrepo.Write{Path: p, Record: step5Record(r)})
			}
		}
		res, err := legacyrepo.Apply(ctx, db, repo, root, writes, key.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		if err := legacyrepo.Persist(ctx, db, res); err != nil {
			t.Fatal(err)
		}
		root = res.Commit
	}
	src := &importSource{key: key, root: root, blocks: map[cid.Cid][]byte{}}
	live2, err := legacyrepo.Live(ctx, db, root, step5DID)
	if err != nil {
		t.Fatal(err)
	}
	for c := range live2 {
		b, err := db.Get(ctx, c)
		if err != nil {
			t.Fatal(err)
		}
		src.blocks[c] = b.RawData()
	}
	return src
}

func (s *importSource) clone() *importSource {
	c := &importSource{key: s.key, root: s.root, blocks: map[cid.Cid][]byte{}}
	for k, v := range s.blocks {
		c.blocks[k] = v
	}
	return c
}

func (s *importSource) car(t *testing.T) []byte {
	t.Helper()
	hb, err := carutil.Header(toA(s.root))
	if err != nil {
		t.Fatal(err)
	}
	out := bytes.NewBuffer(hb)
	var keys []cid.Cid
	for c := range s.blocks {
		keys = append(keys, c)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].KeyString() < keys[j].KeyString() })
	for _, c := range keys {
		if err := carutil.WriteBlock(out, c.Bytes(), s.blocks[c]); err != nil {
			t.Fatal(err)
		}
	}
	return out.Bytes()
}

func (s *importSource) commit(t *testing.T) *irepo.Commit {
	t.Helper()
	var c irepo.Commit
	if err := c.UnmarshalCBOR(bytes.NewReader(s.blocks[s.root])); err != nil {
		t.Fatal(err)
	}
	return &c
}

// setCommit stores c, signed unless sign is false, as the new root.
func (s *importSource) setCommit(t *testing.T, c *irepo.Commit, sign bool) {
	t.Helper()
	if sign {
		unsigned, err := c.UnsignedBytes()
		if err != nil {
			t.Fatal(err)
		}
		if c.Sig, err = s.key.HashAndSign(unsigned); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if err := c.MarshalCBOR(&buf); err != nil {
		t.Fatal(err)
	}
	delete(s.blocks, s.root)
	s.root = dagCID(buf.Bytes())
	s.blocks[s.root] = buf.Bytes()
}

// setDataNode replaces the MST root node with nd and re-signs the commit.
func (s *importSource) setDataNode(t *testing.T, nd imst.NodeData) {
	t.Helper()
	b, c, err := nd.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	commit := s.commit(t)
	delete(s.blocks, commit.Data)
	s.blocks[*c] = b
	commit.Data = *c
	s.setCommit(t, commit, true)
}

// editNode applies edit to the first node (depth first) it changes, then
// re-encodes the node's ancestors and re-signs the commit.
func (s *importSource) editNode(t *testing.T, edit func(nd *imst.NodeData) bool) {
	t.Helper()
	var visit func(c cid.Cid) (cid.Cid, bool)
	visit = func(c cid.Cid) (cid.Cid, bool) {
		nd, err := imst.NodeDataFromCBOR(bytes.NewReader(s.blocks[c]))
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
		s.blocks[*nc] = b
		return *nc, true
	}
	commit := s.commit(t)
	nc, ok := visit(commit.Data)
	if !ok {
		t.Fatal("no node to edit")
	}
	commit.Data = nc
	s.setCommit(t, commit, true)
}

func nodeKeys(nd *imst.NodeData) [][]byte {
	var keys [][]byte
	var prev []byte
	for _, e := range nd.Entries {
		k := append(append([]byte(nil), prev[:e.PrefixLen]...), e.KeySuffix...)
		keys = append(keys, k)
		prev = k
	}
	return keys
}

func (s *importSource) dataNode(t *testing.T) imst.NodeData {
	t.Helper()
	nd, err := imst.NodeDataFromCBOR(bytes.NewReader(s.blocks[s.commit(t).Data]))
	if err != nil {
		t.Fatal(err)
	}
	return *nd
}

// Test 5: import accepts and rejects the same CARs as the legacy import,
// and reads the same records from the ones it accepts.
func TestStep5ImportMatchesLegacy(t *testing.T) {
	r := rand.New(rand.NewSource(55))
	base := buildImportSource(t, r)
	firstChild := func(t *testing.T, s *importSource) cid.Cid {
		nd := s.dataNode(t)
		if nd.Left != nil {
			return *nd.Left
		}
		for _, e := range nd.Entries {
			if e.Right != nil {
				return *e.Right
			}
		}
		t.Fatal("fixture root node has no children")
		return cid.Undef
	}
	cases := []struct {
		name   string
		paths  []string // extra record paths for the source repo
		mutate func(t *testing.T, s *importSource)
		accept bool
		// strict marks an allowed difference: legacy accepted the CAR,
		// the new import refuses it.
		strict bool
	}{
		{name: "valid", accept: true},
		{name: "unrelated extra block", accept: true, mutate: func(t *testing.T, s *importSource) {
			b := []byte{0xa1, 0x61, 0x61, 0x01}
			s.blocks[dagCID(b)] = b
		}},
		{name: "v2 commit", mutate: func(t *testing.T, s *importSource) {
			c := s.commit(t)
			c.Version = 2
			s.setCommit(t, c, true)
		}},
		{name: "missing sig", mutate: func(t *testing.T, s *importSource) {
			c := s.commit(t)
			c.Sig = nil
			s.setCommit(t, c, false)
		}},
		{name: "invalid rev", mutate: func(t *testing.T, s *importSource) {
			c := s.commit(t)
			c.Rev = "notatid"
			s.setCommit(t, c, true)
		}},
		{name: "invalid DID", mutate: func(t *testing.T, s *importSource) {
			c := s.commit(t)
			c.DID = "not-a-did"
			s.setCommit(t, c, true)
		}},
		{name: "other account", mutate: func(t *testing.T, s *importSource) {
			c := s.commit(t)
			c.DID = "did:plc:zzzzzzzzzzzzzzzzzzzzzzzz"
			s.setCommit(t, c, true)
		}},
		{name: "missing commit", mutate: func(t *testing.T, s *importSource) { delete(s.blocks, s.root) }},
		{name: "missing node", mutate: func(t *testing.T, s *importSource) { delete(s.blocks, firstChild(t, s)) }},
		{name: "missing root node", mutate: func(t *testing.T, s *importSource) { delete(s.blocks, s.commit(t).Data) }},
		{name: "missing record", mutate: func(t *testing.T, s *importSource) {
			delete(s.blocks, s.dataNode(t).Entries[0].Value)
		}},
		// A node must compress each key against the previous one as far as
		// they share bytes. A shorter prefix is a second encoding of the
		// same node, so a second CID for the same tree: the imported root
		// would match no other implementation's, and atmos, which cocoon
		// now opens trees with, refuses to load the node. Refusing it at
		// import keeps cocoon from storing a repo it then cannot open.
		{name: "non-maximal prefix", strict: true, mutate: func(t *testing.T, s *importSource) {
			s.editNode(t, func(nd *imst.NodeData) bool {
				keys := nodeKeys(nd)
				for i, e := range nd.Entries {
					if i > 0 && e.PrefixLen > 0 {
						nd.Entries[i].PrefixLen--
						nd.Entries[i].KeySuffix = keys[i][e.PrefixLen-1:]
						return true
					}
				}
				return false
			})
		}},
		{name: "misordered entries", mutate: func(t *testing.T, s *importSource) {
			s.editNode(t, func(nd *imst.NodeData) bool {
				if len(nd.Entries) < 2 {
					return false
				}
				keys := nodeKeys(nd)
				keys[0], keys[1] = keys[1], keys[0]
				var prev []byte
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
		}},
		{name: "entry-less root over the tree", mutate: func(t *testing.T, s *importSource) {
			left := s.commit(t).Data
			nd := imst.NodeData{Left: &left, Entries: []imst.EntryData{}}
			b, c, err := nd.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			s.blocks[*c] = b
			commit := s.commit(t)
			commit.Data = *c
			s.setCommit(t, commit, true)
		}},
		{name: "record key with a space", paths: []string{"app.bsky.feed.post/bad key"}},
		{name: "key without a collection", paths: []string{"noslash"}},
		{name: "invalid collection", paths: []string{"not_an_nsid/3lmbbsbe4m2aa"}},
		{name: "oversize section", mutate: func(t *testing.T, s *importSource) {
			b := make([]byte, 1<<20+1)
			s.blocks[rawCID(b)] = b
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := base.clone()
			if tc.paths != nil {
				src = buildImportSource(t, rand.New(rand.NewSource(56)), tc.paths...)
			}
			if tc.mutate != nil {
				tc.mutate(t, src)
			}
			body := src.car(t)
			for _, b := range [][]byte{body, body[:len(body)-1]} {
				lcommit, lrecs, lerr := legacyrepo.ReadImport(context.Background(), b, step5DID)
				im, nerr := repocore.ReadImport(context.Background(), b, step5DID)
				if tc.strict && len(b) == len(body) {
					if lerr != nil || nerr == nil {
						t.Fatalf("pinned strictness changed: legacy err=%v, new err=%v", lerr, nerr)
					}
					continue
				}
				if (lerr == nil) != (nerr == nil) {
					t.Fatalf("legacy err=%v, new err=%v", lerr, nerr)
				}
				if len(b) != len(body) {
					if nerr == nil {
						t.Fatal("truncated CAR accepted")
					}
					continue
				}
				if (nerr == nil) != tc.accept {
					t.Fatalf("accepted=%v, want %v (legacy %v, new %v)", nerr == nil, tc.accept, lerr, nerr)
				}
				if nerr != nil {
					continue
				}
				type record struct {
					path string
					cid  acbor.CID
					data []byte
				}
				var nrecs []record
				if err := im.Leaves(func(path string, c acbor.CID) error {
					data, err := im.GetBlock(c)
					nrecs = append(nrecs, record{path, c, data})
					return err
				}); err != nil {
					t.Fatal(err)
				}
				if lcommit.Rev != im.Commit.Rev || toA(lcommit.Data) != im.Commit.Data || len(lrecs) != len(nrecs) {
					t.Fatal("accepted imports differ")
				}
				for i, lr := range lrecs {
					nr := nrecs[i]
					if lr.Path != nr.path || toA(lr.CID) != nr.cid || !bytes.Equal(lr.Data, nr.data) {
						t.Fatalf("record %d differs: %s vs %s", i, lr.Path, nr.path)
					}
				}
			}
		})
	}
}
