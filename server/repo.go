package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/bluesky-social/indigo/api/atproto"
	"github.com/bluesky-social/indigo/events"
	lexutil "github.com/bluesky-social/indigo/lex/util"
	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/ipfscompat"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/metrics"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/recording_blockstore"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/cbor"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/jcalabro/atmos/mst"
	arepo "github.com/jcalabro/atmos/repo"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// openedRepo is a repo loaded at one commit: its tree, fully in memory, and
// the clock its next commit's rev is minted from.
type openedRepo struct {
	did   string
	tree  *mst.Tree
	data  cbor.CID // the tree root the loaded commit names
	clock *atmos.TIDClock
}

type cachedRepo struct {
	mu   sync.Mutex
	repo *openedRepo
	root cbor.CID
}

type RepoMan struct {
	db    *db.DB
	s     *Server
	clock *atmos.TIDClock

	cacheMu sync.Mutex
	cache   map[string]*cachedRepo
}

func NewRepoMan(s *Server) *RepoMan {
	clock := atmos.NewTIDClock(0)

	return &RepoMan{
		s:     s,
		db:    s.db,
		clock: clock,
		cache: make(map[string]*cachedRepo),
	}
}

func (rm *RepoMan) withRepo(ctx context.Context, did string, rootCid cbor.CID, fn func(r *openedRepo) (newRoot cbor.CID, err error)) error {
	rm.cacheMu.Lock()
	cr, ok := rm.cache[did]
	if !ok {
		cr = &cachedRepo{}
		rm.cache[did] = cr
	}
	rm.cacheMu.Unlock()

	cr.mu.Lock()
	defer cr.mu.Unlock()

	if cr.repo == nil || cr.root != rootCid {
		bs := rm.s.getBlockstore(ctx, did)
		r, err := openRepo(bs, rootCid, did)
		if err != nil {
			return err
		}
		cr.repo = r
		cr.root = rootCid
	}

	newRoot, err := fn(cr.repo)
	if err != nil {
		// invalidate on error since the tree may be partially mutated
		cr.repo = nil
		cr.root = cbor.CID{}
		return err
	}

	cr.root = newRoot
	return nil
}

type OpType string

var (
	OpTypeCreate = OpType("com.atproto.repo.applyWrites#create")
	OpTypeUpdate = OpType("com.atproto.repo.applyWrites#update")
	OpTypeDelete = OpType("com.atproto.repo.applyWrites#delete")
)

func (ot OpType) String() string {
	return string(ot)
}

type Op struct {
	Type       OpType          `json:"$type"`
	Collection string          `json:"collection"`
	Rkey       *string         `json:"rkey,omitempty"`
	Validate   *bool           `json:"validate,omitempty"`
	SwapRecord *repoSwap       `json:"-"` // nil: unchecked
	Record     *MarshalableMap `json:"record,omitempty"`
}

var errInvalidSwap = errors.New("InvalidSwap")

type MarshalableMap map[string]any

func (mm *MarshalableMap) MarshalCBOR(w io.Writer) error {
	data, err := lexdata.EncodeCBOR(*mm)
	if err != nil {
		return err
	}

	w.Write(data)

	return nil
}

type ApplyWriteResult struct {
	Type             *string     `json:"$type,omitempty"`
	Uri              *string     `json:"uri,omitempty"`
	Cid              *string     `json:"cid,omitempty"`
	Commit           *RepoCommit `json:"commit,omitempty"`
	ValidationStatus *string     `json:"validationStatus,omitempty"`
}

type RepoCommit struct {
	Cid string `json:"cid"`
	Rev string `json:"rev"`
}

// openRepo loads the repo at commit rootCid, with every tree node read and
// checked up front.
func openRepo(bs mst.BlockStore, rootCid cbor.CID, did string) (*openedRepo, error) {
	commit, err := repocore.ReadCommit(bs, rootCid)
	if err != nil {
		return nil, err
	}

	tree := mst.LoadTree(bs, commit.Data)
	if err := tree.LoadAll(); err != nil {
		return nil, fmt.Errorf("loading MST: %w", err)
	}

	return &openedRepo{
		did:   did,
		tree:  tree,
		data:  commit.Data,
		clock: repocore.ClockFor(commit.Rev),
	}, nil
}

// readRepoCommit reads the previous commit for the firehose's since and prevData.
func readRepoCommit(bs mst.BlockStore, root cbor.CID) (*arepo.Commit, error) {
	return repocore.ReadCommit(bs, root)
}

// commitRepo writes the tree's changed nodes and a new signed commit to bs,
// and returns the commit's CID and rev.
func commitRepo(bs mst.BlockStore, r *openedRepo, signingKey []byte) (cbor.CID, string, error) {
	data, err := r.tree.WriteBlocks(bs)
	if err != nil {
		return cbor.CID{}, "", fmt.Errorf("writing MST blocks: %w", err)
	}

	commit := &arepo.Commit{
		DID:     r.did,
		Version: repocore.Version,
		Data:    data,
		Rev:     r.clock.Next().String(),
	}

	privkey, err := atcrypto.ParsePrivateK256(signingKey)
	if err != nil {
		return cbor.CID{}, "", fmt.Errorf("parsing signing key: %w", err)
	}
	if err := commit.Sign(privkey); err != nil {
		return cbor.CID{}, "", fmt.Errorf("signing commit: %w", err)
	}

	commitCid, b, err := repocore.EncodeCommit(commit)
	if err != nil {
		return cbor.CID{}, "", fmt.Errorf("marshaling commit: %w", err)
	}
	if err := bs.PutBlock(commitCid, b); err != nil {
		return cbor.CID{}, "", fmt.Errorf("writing commit block: %w", err)
	}

	r.data = data
	return commitCid, commit.Rev, nil
}

func putRecordBlock(bs mst.BlockStore, rec *MarshalableMap) (cbor.CID, error) {
	b, err := lexdata.EncodeCBOR(*rec)
	if err != nil {
		return cbor.CID{}, err
	}
	c := cbor.ComputeCID(cbor.CodecDagCBOR, b)
	if err := bs.PutBlock(c, b); err != nil {
		return cbor.CID{}, err
	}
	return c, nil
}

// removedBlocks returns the blocks a commit supersedes, to delete from
// storage once it is persisted:
//
//   - MST node blocks reachable before and not now;
//   - record blocks linked before and not now (updates and deletes);
//   - the previous commit block;
//   - blocks this commit wrote that ended up unlinked, eg a record created
//     and then deleted in the same batch.
//
// The new commit block is always kept. This mirrors the reference PDS
// DataDiff removedCids, including its cancel-out for same-batch churn.
func removedBlocks(bs *recording_blockstore.RecordingBlockstore, tree *mst.Tree, prevData, newData, prevCommit, newCommit cbor.CID, opPaths []string) ([]cbor.CID, error) {
	diff, err := repocore.DiffTrees(bs, prevData, newData, bs.Wrote)
	if err != nil {
		return nil, err
	}

	// A record CID is linked if any key in the new tree holds it. The keys
	// this commit touched answer most lookups; the whole tree is walked only
	// for a CID they do not hold.
	near := map[cbor.CID]bool{}
	for _, p := range opPaths {
		v, err := tree.Get(p)
		if err != nil {
			return nil, err
		}
		if v != nil {
			near[*v] = true
		}
	}
	var all map[cbor.CID]bool
	leafLinked := func(c cbor.CID) (bool, error) {
		if near[c] {
			return true, nil
		}
		if all == nil {
			all = map[cbor.CID]bool{}
			if err := tree.Walk(func(_ string, v cbor.CID) error {
				all[v] = true
				return nil
			}); err != nil {
				return false, err
			}
		}
		return all[c], nil
	}
	linked := func(c cbor.CID) (bool, error) {
		if c == newCommit || diff.NewNodes[c] {
			return true, nil
		}
		return leafLinked(c)
	}

	removed := map[cbor.CID]bool{}
	consider := func(c cbor.CID) error {
		if removed[c] {
			return nil
		}
		ok, err := linked(c)
		if err != nil {
			return err
		}
		if !ok {
			removed[c] = true
		}
		return nil
	}
	for _, c := range diff.RemovedNodes {
		if err := consider(c); err != nil {
			return nil, err
		}
	}
	for _, c := range diff.RemovedLeaves {
		if err := consider(c); err != nil {
			return nil, err
		}
	}
	if err := consider(prevCommit); err != nil {
		return nil, err
	}
	for _, b := range bs.GetWriteLog() {
		if err := consider(b.CID); err != nil {
			return nil, err
		}
	}

	out := make([]cbor.CID, 0, len(removed))
	for c := range removed {
		out = append(out, c)
	}
	return out, nil
}

// errAccountTakenDown marks a write refused because the account is taken down.
type errAccountTakenDown struct{}

func (errAccountTakenDown) Error() string { return "account taken down" }

// Serializes repository mutations within this server process.
func (s *Server) lockRepoWrite(did string) func() {
	value, _ := s.repoWriteLocks.LoadOrStore(did, &sync.Mutex{})
	mu := value.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// treeGet is indigo's Tree.Get: an empty or over-long key is an error.
func treeGet(t *mst.Tree, path string) (*cbor.CID, error) {
	if len(path) == 0 || len(path) > 1024 {
		return nil, repocore.ErrInvalidKey
	}
	return t.Get(path)
}

func lexLink(c cbor.CID) lexutil.LexLink { return lexutil.LexLink(ipfscompat.ToIPFS(c)) }

func (rm *RepoMan) applyWrites(ctx context.Context, urepo models.Repo, writes []Op, swapCommit *repoSwap, authorize func(collection, action string) error) ([]ApplyWriteResult, error) {
	unlock := rm.s.lockRepoWrite(urepo.Did)
	defer unlock()
	// A taken-down account cannot write, and writes within this process are
	// serialized by the write lock.
	current, err := rm.s.getRepoActorByDid(ctx, urepo.Did)
	if err != nil {
		return nil, err
	}
	if current.Repo.TakenDown() {
		return nil, errAccountTakenDown{}
	}
	urepo = current.Repo
	rootcid, err := cbor.ParseCIDBytes(urepo.Root)
	if err != nil {
		return nil, err
	}
	if swapCommit != nil && !swapCommit.matches(swapKey(rootcid)) {
		return nil, errInvalidSwap
	}

	// Stage blocks in memory until the whole batch is ready to commit.
	dbs := sqlite_blockstore.NewReadOnly(ctx, urepo.Did, rm.db)
	bs := recording_blockstore.New(dbs)

	// Use the signed commit for both previous-state fields, as the reference PDS
	// does. Legacy database revisions can be malformed or stale.
	previous, err := readRepoCommit(dbs, rootcid)
	if err != nil {
		return nil, err
	}
	prevDataLink := lexLink(previous.Data)
	var since *string
	if isValidRev(previous.Rev) {
		since = &previous.Rev
	}

	var results []ApplyWriteResult
	var ops []*repocore.Op
	var entries []models.Record
	var newroot cbor.CID
	var newData cbor.CID
	var rev string
	var removedCids []cbor.CID

	if err := rm.withRepo(ctx, urepo.Did, rootcid, func(r *openedRepo) (cbor.CID, error) {
		// Authorize the entire batch under the write lock before persisting blocks.
		// Earlier operations in the batch affect whether a later write creates or updates.
		present := make(map[string]bool)
		for i := range writes {
			op := &writes[i]
			if op.Rkey == nil {
				if op.Type != OpTypeCreate {
					return cbor.CID{}, fmt.Errorf("invalid rkey")
				}
				op.Rkey = to.StringPtr(rm.clock.Next().String())
			}
			path := fmt.Sprintf("%s/%s", op.Collection, *op.Rkey)
			exists, seen := present[path]
			if !seen {
				existing, err := treeGet(r.tree, path)
				if err != nil {
					return cbor.CID{}, err
				}
				exists = existing != nil
			}
			action := actionForOpType(op.Type)
			if op.Type == OpTypeCreate || op.Type == OpTypeUpdate {
				action = "create"
				if exists {
					action = "update"
					op.Type = OpTypeUpdate
				}
			}
			if authorize != nil {
				if err := authorize(op.Collection, action); err != nil {
					return cbor.CID{}, err
				}
			}
			if op.SwapRecord != nil {
				existing, err := treeGet(r.tree, path)
				if err != nil {
					return cbor.CID{}, err
				}
				var current *cidutil.Key
				if existing != nil {
					current = swapKey(*existing)
				}
				if !op.SwapRecord.matches(current) {
					return cbor.CID{}, errInvalidSwap
				}
			}
			present[path] = op.Type != OpTypeDelete
		}

		// The tree before this batch, to find the blocks the commit supersedes.
		prevData := r.data

		entries = make([]models.Record, 0, len(writes))
		var opPaths []string
		for _, op := range writes {
			path := fmt.Sprintf("%s/%s", op.Collection, *op.Rkey)
			opPaths = append(opPaths, path)

			// validate the record key is actually valid
			_, err := atmos.ParseRecordKey(*op.Rkey)
			if err != nil {
				return cbor.CID{}, err
			}

			switch op.Type {
			case OpTypeCreate:
				// HACK: this fixes some type conversions, mainly around integers
				b, err := json.Marshal(*op.Record)
				if err != nil {
					return cbor.CID{}, err
				}
				out, err := lexdata.ParseJSON(b)
				if err != nil {
					return cbor.CID{}, err
				}
				mm := MarshalableMap(out)

				// HACK: if a record doesn't contain a $type, we can manually set it here based on the op's collection
				if mm["$type"] == "" {
					mm["$type"] = op.Collection
				}

				nc, err := putRecordBlock(bs, &mm)
				if err != nil {
					return cbor.CID{}, err
				}

				atpOp, err := repocore.ApplyOp(r.tree, path, &nc)
				if err != nil {
					return cbor.CID{}, err
				}
				ops = append(ops, atpOp)

				d, err := lexdata.EncodeCBOR(mm)
				if err != nil {
					return cbor.CID{}, err
				}

				entries = append(entries, models.Record{
					Did:       urepo.Did,
					CreatedAt: rm.clock.Next().String(),
					Nsid:      op.Collection,
					Rkey:      *op.Rkey,
					Cid:       nc.String(),
					Value:     d,
				})

				results = append(results, ApplyWriteResult{
					Type:             to.StringPtr(OpTypeCreate.String()),
					Uri:              to.StringPtr("at://" + urepo.Did + "/" + op.Collection + "/" + *op.Rkey),
					Cid:              to.StringPtr(nc.String()),
					ValidationStatus: to.StringPtr("valid"), // TODO: obviously this might not be true atm lol
				})
			case OpTypeDelete:
				// try to find the old record in the database
				var old models.Record
				if err := rm.db.Raw(ctx, "SELECT value FROM records WHERE did = ? AND nsid = ? AND rkey = ?", nil, urepo.Did, op.Collection, op.Rkey).Scan(&old).Error; err != nil {
					return cbor.CID{}, err
				}

				// TODO: this is really confusing, and looking at it i have no idea why i did this. below when we are doing deletes, we
				// check if `cid` here is nil to indicate if we should delete. that really doesn't make much sense and its super illogical
				// when reading this code. i dont feel like fixing right now though so
				entries = append(entries, models.Record{
					Did:   urepo.Did,
					Nsid:  op.Collection,
					Rkey:  *op.Rkey,
					Value: old.Value,
				})

				atpOp, err := repocore.ApplyOp(r.tree, path, nil)
				if err != nil {
					return cbor.CID{}, err
				}
				ops = append(ops, atpOp)

				results = append(results, ApplyWriteResult{
					Type: to.StringPtr(OpTypeDelete.String()),
				})
			case OpTypeUpdate:
				// HACK: same hack as above for type fixes
				b, err := json.Marshal(*op.Record)
				if err != nil {
					return cbor.CID{}, err
				}
				out, err := lexdata.ParseJSON(b)
				if err != nil {
					return cbor.CID{}, err
				}
				mm := MarshalableMap(out)

				nc, err := putRecordBlock(bs, &mm)
				if err != nil {
					return cbor.CID{}, err
				}

				atpOp, err := repocore.ApplyOp(r.tree, path, &nc)
				if err != nil {
					return cbor.CID{}, err
				}
				ops = append(ops, atpOp)

				d, err := lexdata.EncodeCBOR(mm)
				if err != nil {
					return cbor.CID{}, err
				}

				entries = append(entries, models.Record{
					Did:       urepo.Did,
					CreatedAt: rm.clock.Next().String(),
					Nsid:      op.Collection,
					Rkey:      *op.Rkey,
					Cid:       nc.String(),
					Value:     d,
				})

				results = append(results, ApplyWriteResult{
					Type:             to.StringPtr(OpTypeUpdate.String()),
					Uri:              to.StringPtr("at://" + urepo.Did + "/" + op.Collection + "/" + *op.Rkey),
					Cid:              to.StringPtr(nc.String()),
					ValidationStatus: to.StringPtr("valid"), // TODO: obviously this might not be true atm lol
				})
			}
		}

		// commit and get the new root
		var commitErr error
		newroot, rev, commitErr = commitRepo(bs, r, urepo.SigningKey)
		if commitErr != nil {
			return cbor.CID{}, commitErr
		}
		if isValidRev(urepo.Rev) && rev <= urepo.Rev {
			return cbor.CID{}, fmt.Errorf("repository revision cannot advance beyond %s", urepo.Rev)
		}
		newData = r.data

		removedCids, err = removedBlocks(bs, r.tree, prevData, newData, rootcid, newroot, opPaths)
		if err != nil {
			return cbor.CID{}, err
		}

		return newroot, nil
	}); err != nil {
		return nil, err
	}

	// create a buffer for dumping our new cbor into
	buf, err := commitCAR(bs, dbs, newroot, newData, ops)
	if err != nil {
		return nil, err
	}

	// create the repo ops for the firehose from the tracked operations
	repoOps := make([]*atproto.SyncSubscribeRepos_RepoOp, 0, len(ops))
	for _, op := range ops {
		if op.IsCreate() || op.IsUpdate() {
			kind := "create"
			if op.IsUpdate() {
				kind = "update"
			}

			ll := lexLink(*op.Value)
			repoOp := &atproto.SyncSubscribeRepos_RepoOp{
				Action: kind,
				Path:   op.Path,
				Cid:    &ll,
			}

			// Updates must advertise the superseded record CID: the lexicon
			// marks `prev` as required for update and delete frames, and
			// consumers (including the relay's op parser) reject an update
			// without it. A create has no previous value, so the field stays
			// unset.
			if op.IsUpdate() {
				prev := lexLink(*op.Prev)
				repoOp.Prev = &prev
			}

			repoOps = append(repoOps, repoOp)
		} else if op.IsDelete() {
			ll := lexLink(*op.Prev)
			repoOps = append(repoOps, &atproto.SyncSubscribeRepos_RepoOp{
				Action: "delete",
				Path:   op.Path,
				Cid:    nil,
				Prev:   &ll,
			})
		}
	}

	event := &events.XRPCStreamEvent{
		RepoCommit: &atproto.SyncSubscribeRepos_Commit{
			Repo:     urepo.Did,
			Blocks:   buf,
			Rev:      rev,
			Since:    since,
			Commit:   lexLink(newroot),
			PrevData: &prevDataLink,
			Time:     time.Now().Format(time.RFC3339Nano),
			Ops:      repoOps,
			TooBig:   false,
		},
	}
	var s3Deletes []cidutil.Key
	write := func(tx *db.DB) error {
		persisted := sqlite_blockstore.New(ctx, urepo.Did, tx)
		for _, block := range bs.GetWriteLog() {
			if err := persisted.PutBlock(block.CID, block.Data); err != nil {
				return err
			}
		}
		var err error
		event.RepoCommit.Blobs, s3Deletes, err = indexRecords(ctx, tx, urepo.Did, rev, entries)
		if err != nil {
			return err
		}
		if err := tx.Exec(ctx, "UPDATE repos SET root = ?, rev = ? WHERE did = ?", nil, newroot.Bytes(), rev, urepo.Did).Error; err != nil {
			return err
		}
		if err := syncPublicBlobIndexRev(ctx, tx, urepo.Did); err != nil {
			return err
		}
		return persisted.DeleteMany(ctx, removedCids)
	}
	if urepo.Active() {
		err = rm.s.evtpersister.persistWith(ctx, event, write)
	} else {
		err = rm.db.Transaction(ctx, write)
	}
	if err != nil {
		return nil, err
	}
	rm.s.queueS3Deletes(urepo.Did, s3Deletes)

	for _, result := range results {
		if result.Type != nil {
			metrics.RepoOperations.WithLabelValues(*result.Type).Inc()
		}
	}

	for i := range results {
		results[i].Type = to.StringPtr(*results[i].Type + "Result")
		results[i].Commit = &RepoCommit{
			Cid: newroot.String(),
			Rev: rev,
		}
	}

	return results, nil
}

// commitCAR is the firehose #commit's blocks: the new commit, the record
// each create or update wrote and each delete removed, every block the
// commit wrote, and every node on the path to each changed key in the new
// tree. Those nodes are what a consumer needs to invert the commit; indigo
// wrote them because it marked them dirty, atmos writes only nodes whose
// content changed.
func commitCAR(bs *recording_blockstore.RecordingBlockstore, dbs mst.BlockStore, newroot, newData cbor.CID, ops []*repocore.Op) ([]byte, error) {
	var buf []byte
	hb, err := carutil.Header(newroot)
	if err != nil {
		return nil, err
	}
	out := bytesWriter{&buf}
	out.write(hb)
	written := map[cbor.CID]bool{}
	put := func(c cbor.CID) error {
		if written[c] {
			return nil
		}
		data, err := dbs.GetBlock(c)
		if err != nil {
			return err
		}
		written[c] = true
		return carutil.WriteBlock(out, c.Bytes(), data)
	}
	for _, op := range ops {
		switch {
		case op.IsCreate() || op.IsUpdate():
			if err := put(*op.Value); err != nil {
				return nil, err
			}
		case op.IsDelete():
			if err := put(*op.Prev); err != nil {
				return nil, err
			}
		}
	}
	for _, blk := range bs.GetWriteLog() {
		if written[blk.CID] {
			continue
		}
		written[blk.CID] = true
		if err := carutil.WriteBlock(out, blk.CID.Bytes(), blk.Data); err != nil {
			return nil, err
		}
	}
	for _, op := range ops {
		if !op.IsCreate() && !op.IsUpdate() && !op.IsDelete() {
			continue
		}
		path, _, err := repocore.PathNodes(dbs, newData, op.Path)
		if err != nil {
			return nil, err
		}
		for _, c := range path {
			if err := put(c); err != nil {
				return nil, err
			}
		}
	}
	return buf, nil
}

type bytesWriter struct{ b *[]byte }

func (w bytesWriter) Write(p []byte) (int, error) {
	*w.b = append(*w.b, p...)
	return len(p), nil
}

func (w bytesWriter) write(p []byte) { *w.b = append(*w.b, p...) }

// getRecordProof returns the head commit and the blocks proving collection/
// rkey under it: the commit, the MST nodes on the key's path and the record.
func (rm *RepoMan) getRecordProof(ctx context.Context, urepo models.Repo, collection, rkey string) (cbor.CID, []carutil.Block, error) {
	commitCid, err := cbor.ParseCIDBytes(urepo.Root)
	if err != nil {
		return cbor.CID{}, nil, err
	}

	dbs := rm.s.getBlockstore(ctx, urepo.Did)
	path := collection + "/" + rkey

	commitData, err := dbs.GetBlock(commitCid)
	if err != nil {
		return cbor.CID{}, nil, fmt.Errorf("reading commit block for proof: %w", err)
	}
	commit, err := repocore.DecodeCommit(commitData)
	if err != nil {
		return cbor.CID{}, nil, fmt.Errorf("parsing commit block: %w", err)
	}
	if !validKeyLength(path) {
		return cbor.CID{}, nil, repocore.ErrInvalidKey
	}
	nodes, recordCid, err := repocore.PathNodes(dbs, commit.Data, path)
	if err != nil {
		return cbor.CID{}, nil, err
	}
	if recordCid == nil {
		return cbor.CID{}, nil, fmt.Errorf("record not found: %s", path)
	}

	proof := []carutil.Block{{CID: commitCid, Data: commitData}}
	for _, nc := range nodes {
		b, err := dbs.GetBlock(nc)
		if err != nil {
			return cbor.CID{}, nil, fmt.Errorf("reading MST node for proof: %w", err)
		}
		proof = append(proof, carutil.Block{CID: nc, Data: b})
	}
	recordBlk, err := dbs.GetBlock(*recordCid)
	if err != nil {
		return cbor.CID{}, nil, fmt.Errorf("reading record block for proof: %w", err)
	}
	proof = append(proof, carutil.Block{CID: *recordCid, Data: recordBlk})

	return commitCid, proof, nil
}

func validKeyLength(key string) bool { return len(key) > 0 && len(key) <= 1024 }

// Each record contributes at most one reference to a given blob.
func getBlobCidsFromCbor(raw []byte) ([]cidutil.Key, error) {
	var cids []cidutil.Key

	if len(raw) == 0 {
		return nil, nil
	}

	decoded, err := lexdata.DecodeStoredRecord(raw)
	if err != nil {
		return nil, fmt.Errorf("error unmarshaling cbor: %w", err)
	}

	seen := make(map[cidutil.Key]bool)
	for _, blob := range lexdata.ExtractBlobs(decoded) {
		c := cidutil.KeyOf(blob.Ref.CID())
		if !seen[c] {
			cids = append(cids, c)
			seen[c] = true
		}
	}

	return cids, nil
}

// storedBlobCids is getBlobCidsFromCbor for a value already in the records
// table. A value the current reader refuses but that is well-formed CBOR was
// written by an older version (a CIDv0 link from a client, an encoding the
// old import fallback accepted). Its blob references are still found, with
// lexdata.LegacyBlobRefs, so reference counts and the public blob index stay
// exact and garbage collection never frees a blob it still names. Only a
// value that is not CBOR at all is an error, as before. Refs are
// cidutil.Keys, so a CIDv0 ref such a record holds is still counted.
func storedBlobCids(record models.Record) ([]cidutil.Key, error) {
	cids, err := getBlobCidsFromCbor(record.Value)
	if err == nil {
		return cids, nil
	}
	legacy, lerr := lexdata.LegacyBlobRefs(record.Value)
	if lerr != nil {
		return nil, err
	}
	slog.Default().Warn("stored record is unreadable by the current reader; counting its blobs from a structural scan",
		"did", record.Did, "collection", record.Nsid, "rkey", record.Rkey, "error", err)
	seen := make(map[cidutil.Key]bool, len(legacy))
	cids = cids[:0]
	for _, c := range legacy {
		if !seen[c] {
			seen[c] = true
			cids = append(cids, c)
		}
	}
	return cids, nil
}

func countBlobRefs(records []models.Record) (map[cidutil.Key]int, error) {
	refs := make(map[cidutil.Key]int)
	for _, record := range records {
		cids, err := storedBlobCids(record)
		if err != nil {
			return nil, err
		}
		for _, c := range cids {
			refs[c]++
		}
	}
	return refs, nil
}

// Each transaction advances at most this many legacy records. Startup finishes
// all batches before serving. The cursor and rows commit together, allowing a
// failed upgrade to resume without treating a partial index as complete.
// This bounds record count, not bytes: the batch plus one lookahead record is
// loaded in memory, and legacy records can vary substantially in size.
const publicBlobBackfillBatch = 2048

// Caller holds the repository write lock and supplies a write transaction.
func advancePublicBlobIndex(ctx context.Context, tx *db.DB, did string) (bool, error) {
	var state models.PublicBlobIndex
	result := tx.Client().WithContext(ctx).Where("did = ?", did).Find(&state)
	if result.Error != nil {
		return false, result.Error
	}
	if state.Complete {
		return true, nil
	}
	if result.RowsAffected == 0 {
		// A missing marker is not proof of completeness, even if rows exist.
		if err := tx.Exec(ctx, "DELETE FROM public_blob_refs WHERE did = ?", nil, did).Error; err != nil {
			return false, err
		}
		state.Did = did
	}
	var records []models.Record
	if err := tx.Client().WithContext(ctx).Where("did = ? AND (nsid, rkey) > (?, ?)", did, state.Nsid, state.Rkey).
		Order("nsid, rkey").Limit(publicBlobBackfillBatch + 1).Find(&records).Error; err != nil {
		return false, err
	}
	state.Complete = len(records) <= publicBlobBackfillBatch
	if !state.Complete {
		records = records[:publicBlobBackfillBatch]
	}
	for _, record := range records {
		if _, err := replacePublicBlobRefs(ctx, tx, record, ""); err != nil {
			return false, err
		}
		state.Nsid, state.Rkey = record.Nsid, record.Rkey
	}
	if err := tx.Save(ctx, &state, nil).Error; err != nil {
		return false, err
	}
	return state.Complete, nil
}

// preparePublicBlobIndex runs offline at startup, or under lockRepoWrite for
// an upload. New accounts need only the empty-index marker, not a retry cycle.
func (s *Server) preparePublicBlobIndex(ctx context.Context, did string) error {
	var state models.PublicBlobIndex
	if err := s.db.Client().WithContext(ctx).Where("did = ?", did).Find(&state).Error; err != nil {
		return err
	}
	if state.Complete {
		return nil
	}
	for {
		var complete bool
		err := s.db.Transaction(ctx, func(tx *db.DB) error {
			if tx.Client().Dialector.Name() == "sqlite" {
				if err := tx.Exec(ctx, "UPDATE records SET rkey = rkey WHERE 1 = 0", nil).Error; err != nil {
					return err
				}
			}
			var err error
			complete, err = advancePublicBlobIndex(ctx, tx, did)
			if err != nil {
				return err
			}
			return syncPublicBlobIndexRev(ctx, tx, did)
		})
		if err != nil || complete {
			return err
		}
	}
}

// syncPublicBlobIndexRev records that the index matches the repository's
// current revision. Call it in the transaction that changes the records.
func syncPublicBlobIndexRev(ctx context.Context, tx *db.DB, did string) error {
	return tx.Client().WithContext(ctx).Model(&models.PublicBlobIndex{}).Where("did = ?", did).
		Update("rev", gorm.Expr("(SELECT rev FROM repos WHERE repos.did = ?)", did)).Error
}

// Migrations run with no other process writing the database.
func (s *Server) migratePublicBlobIndexes(ctx context.Context) error {
	// The covering index also serves unfiltered listings. Retire its redundant
	// prefix only after the schema migration has created the replacement.
	migrator := s.db.Client().WithContext(ctx).Migrator()
	if migrator.HasIndex(&models.PublicBlobRef{}, "idx_public_blob_did_cid_rev") && migrator.HasIndex(&models.PublicBlobRef{}, "idx_public_blob_did_cid") {
		if err := migrator.DropIndex(&models.PublicBlobRef{}, "idx_public_blob_did_cid"); err != nil {
			return err
		}
	}
	last := ""
	for {
		var repo models.Repo
		result := s.db.Client().WithContext(ctx).Select("did", "rev").Where("did > ?", last).Order("did").Limit(1).Find(&repo)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			return nil
		}
		// An older build that ran after this one changed records without
		// maintaining the index: its revision no longer matches. Rebuild it
		// rather than trust references that may be missing.
		var index models.PublicBlobIndex
		found := s.db.Client().WithContext(ctx).Where("did = ?", repo.Did).Find(&index)
		if found.Error != nil {
			return found.Error
		}
		if found.RowsAffected != 0 && index.Rev != repo.Rev {
			s.logger.Warn("public blob index is behind the repository, rebuilding", "did", repo.Did, "indexRev", index.Rev, "repoRev", repo.Rev)
			if err := s.db.Transaction(ctx, func(tx *db.DB) error {
				for _, model := range []any{&models.PublicBlobRef{}, &models.PublicBlobIndex{}} {
					if err := tx.Client().WithContext(ctx).Where("did = ?", repo.Did).Delete(model).Error; err != nil {
						return err
					}
				}
				return nil
			}); err != nil {
				return fmt.Errorf("resetting public blob index for %s: %w", repo.Did, err)
			}
		}
		if err := s.preparePublicBlobIndex(ctx, repo.Did); err != nil {
			return fmt.Errorf("indexing public blobs for %s: %w", repo.Did, err)
		}
		last = repo.Did
	}
}

func replacePublicBlobRefs(ctx context.Context, tx *db.DB, record models.Record, rev string) ([]cidutil.Key, error) {
	var cids []cidutil.Key
	if record.Cid != "" {
		var err error
		cids, err = storedBlobCids(record)
		if err != nil {
			return nil, err
		}
	}
	if err := tx.Exec(ctx, "DELETE FROM public_blob_refs WHERE did = ? AND nsid = ? AND rkey = ?", nil, record.Did, record.Nsid, record.Rkey).Error; err != nil {
		return nil, err
	}
	refs := make([]models.PublicBlobRef, 0, len(cids))
	for _, c := range cids {
		refs = append(refs, models.PublicBlobRef{Did: record.Did, Nsid: record.Nsid, Rkey: record.Rkey, BlobCid: c.String(), Rev: rev})
	}
	if len(refs) > 0 {
		if err := tx.Client().WithContext(ctx).CreateInBatches(&refs, 100).Error; err != nil {
			return nil, err
		}
	}
	return cids, nil
}

func indexRecords(ctx context.Context, database *db.DB, did, rev string, entries []models.Record) ([]lexutil.LexLink, []cidutil.Key, error) {
	var blobs []lexutil.LexLink
	var s3Deletes []cidutil.Key
	err := database.Transaction(ctx, func(tx *db.DB) error {
		if tx.Client().Dialector.Name() == "sqlite" {
			// Reserve write intent before reading a WAL snapshot; no rows change.
			if err := tx.Exec(ctx, "UPDATE records SET rkey = rkey WHERE 1 = 0", nil).Error; err != nil {
				return err
			}
		}
		complete, err := advancePublicBlobIndex(ctx, tx, did)
		if err != nil {
			return err
		}
		deltas := make(map[cidutil.Key]int)
		keep := make(map[cidutil.Key]bool)
		for _, entry := range entries {
			if entry.Did != did {
				return fmt.Errorf("record DID does not match repository")
			}
			var old models.Record
			if err := tx.Raw(ctx, "SELECT value FROM records WHERE did = ? AND nsid = ? AND rkey = ?", nil, did, entry.Nsid, entry.Rkey).Scan(&old).Error; err != nil {
				return err
			}
			old.Did, old.Nsid, old.Rkey = did, entry.Nsid, entry.Rkey
			previous, err := storedBlobCids(old)
			if err != nil {
				return err
			}
			for _, c := range previous {
				deltas[c]--
			}
			current, err := replacePublicBlobRefs(ctx, tx, entry, rev)
			if err != nil {
				return err
			}
			if entry.Cid == "" {
				if err := tx.Delete(ctx, &entry, nil).Error; err != nil {
					return err
				}
				for _, c := range previous {
					blobs = append(blobs, lexutil.LexLink(ipfscompat.KeyToIPFS(c)))
				}
				continue
			}
			if err := tx.Create(ctx, &entry, []clause.Expression{clause.OnConflict{
				Columns: []clause.Column{{Name: "did"}, {Name: "nsid"}, {Name: "rkey"}}, UpdateAll: true,
			}}).Error; err != nil {
				return err
			}
			for _, c := range current {
				deltas[c]++
				keep[c] = true
				blobs = append(blobs, lexutil.LexLink(ipfscompat.KeyToIPFS(c)))
			}
		}
		// Apply the batch's net change before removing any unused payloads.
		for c, delta := range deltas {
			if !complete {
				// Legacy counts can be wrong. Never GC from a partial index.
				if err := tx.Exec(ctx, "UPDATE blobs SET ref_count = ref_count + ? WHERE did = ? AND cid = ?", nil, delta, did, c.Bytes()).Error; err != nil {
					return err
				}
				continue
			}
			var count int64
			if err := tx.Raw(ctx, "SELECT COUNT(*) FROM public_blob_refs WHERE did = ? AND blob_cid = ?", nil, did, c.String()).Scan(&count).Error; err != nil {
				return err
			}
			if err := tx.Exec(ctx, "UPDATE blobs SET ref_count = ? WHERE did = ? AND cid = ?", nil, count, did, c.Bytes()).Error; err != nil {
				return err
			}
			// As in the reference PDS, keep uploads named by any create or
			// update even if a later write in this batch removes the link.
			if count > 0 || keep[c] {
				continue
			}
			// A blob a space record still names keeps its bytes.
			var inSpaces int64
			if err := tx.Raw(ctx, "SELECT COUNT(*) FROM space_record_blobs WHERE did = ? AND blob_cid = ?", nil, did, c.String()).Scan(&inSpaces).Error; err != nil {
				return err
			}
			if inSpaces > 0 {
				continue
			}
			inS3, err := deleteUnreferencedBlob(tx.Client(), did, c)
			if err != nil {
				return err
			}
			if inS3 {
				s3Deletes = append(s3Deletes, c)
			}
		}
		return nil
	})
	return blobs, s3Deletes, err
}

// swapKey is the key of a CID read from the repo, for comparing with a swap.
func swapKey(c cbor.CID) *cidutil.Key {
	k := cidutil.KeyOf(c)
	return &k
}
