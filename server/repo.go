package server

import (
	"bytes"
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
	atp "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/bluesky-social/indigo/atproto/repo/mst"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/bluesky-social/indigo/events"
	lexutil "github.com/bluesky-social/indigo/lex/util"
	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/ipfscompat"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/metrics"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/recording_blockstore"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	blocks "github.com/ipfs/go-block-format"
	"github.com/ipfs/go-cid"
	blockstore "github.com/ipfs/go-ipfs-blockstore"
	"github.com/jcalabro/atmos"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/multiformats/go-multihash"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type cachedRepo struct {
	mu   sync.Mutex
	repo *atp.Repo
	root cid.Cid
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

func (rm *RepoMan) withRepo(ctx context.Context, did string, rootCid cid.Cid, fn func(r *atp.Repo) (newRoot cid.Cid, err error)) error {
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
		bs := rm.s.getBlockstore(did)
		r, err := openRepo(ctx, bs, rootCid, did)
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
		cr.root = cid.Undef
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

type FirehoseOp struct {
	Cid    cid.Cid
	Path   string
	Action string
}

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

func openRepo(ctx context.Context, bs atp.RepoBlockSource, rootCid cid.Cid, did string) (*atp.Repo, error) {
	commitBlock, err := bs.Get(ctx, rootCid)
	if err != nil {
		return nil, fmt.Errorf("reading commit block: %w", err)
	}

	var commit atp.Commit
	if err := commit.UnmarshalCBOR(bytes.NewReader(commitBlock.RawData())); err != nil {
		return nil, fmt.Errorf("parsing commit block: %w", err)
	}

	tree, err := mst.LoadTreeFromStore(ctx, bs, commit.Data)
	if err != nil {
		return nil, fmt.Errorf("loading MST: %w", err)
	}

	clk := syntax.ClockFromTID(syntax.TID(commit.Rev))
	return &atp.Repo{
		DID:         syntax.DID(did),
		Clock:       &clk,
		MST:         *tree,
		RecordStore: bs,
	}, nil
}

// readRepoCommit reads the previous commit for the firehose's since and prevData.
func readRepoCommit(ctx context.Context, bs blockstore.Blockstore, root cid.Cid) (*atp.Commit, error) {
	commitBlock, err := bs.Get(ctx, root)
	if err != nil {
		return nil, fmt.Errorf("reading commit block: %w", err)
	}

	var commit atp.Commit
	if err := commit.UnmarshalCBOR(bytes.NewReader(commitBlock.RawData())); err != nil {
		return nil, fmt.Errorf("parsing commit block: %w", err)
	}

	return &commit, nil
}

// signCommit is indigo's Commit.Sign with an atmos key: it signs the
// commit's unsigned CBOR and sets Sig.
func signCommit(c *atp.Commit, key atcrypto.PrivateKey) error {
	unsigned, err := c.UnsignedBytes()
	if err != nil {
		return err
	}
	sig, err := key.HashAndSign(unsigned)
	if err != nil {
		return err
	}
	c.Sig = sig
	return nil
}

// verifyCommitSignature is indigo's Commit.VerifySignature with an atmos key
// (strict, low-S only).
func verifyCommitSignature(c *atp.Commit, pub atcrypto.PublicKey) error {
	if c.Sig == nil {
		return fmt.Errorf("commit is not signed")
	}
	unsigned, err := c.UnsignedBytes()
	if err != nil {
		return err
	}
	return pub.HashAndVerify(unsigned, c.Sig)
}

func commitRepo(ctx context.Context, bs blockstore.Blockstore, r *atp.Repo, signingKey []byte) (cid.Cid, string, error) {
	if _, err := r.MST.WriteDiffBlocks(ctx, bs); err != nil {
		return cid.Undef, "", fmt.Errorf("writing MST blocks: %w", err)
	}

	commit, err := r.Commit()
	if err != nil {
		return cid.Undef, "", fmt.Errorf("creating commit: %w", err)
	}

	privkey, err := atcrypto.ParsePrivateK256(signingKey)
	if err != nil {
		return cid.Undef, "", fmt.Errorf("parsing signing key: %w", err)
	}
	if err := signCommit(commit, privkey); err != nil {
		return cid.Undef, "", fmt.Errorf("signing commit: %w", err)
	}

	buf := new(bytes.Buffer)
	if err := commit.MarshalCBOR(buf); err != nil {
		return cid.Undef, "", fmt.Errorf("marshaling commit: %w", err)
	}

	pref := cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256)
	commitCid, err := pref.Sum(buf.Bytes())
	if err != nil {
		return cid.Undef, "", fmt.Errorf("computing commit CID: %w", err)
	}

	blk, err := blocks.NewBlockWithCid(buf.Bytes(), commitCid)
	if err != nil {
		return cid.Undef, "", fmt.Errorf("creating commit block: %w", err)
	}
	if err := bs.Put(ctx, blk); err != nil {
		return cid.Undef, "", fmt.Errorf("writing commit block: %w", err)
	}

	return commitCid, commit.Rev, nil
}

func putRecordBlock(ctx context.Context, bs blockstore.Blockstore, rec *MarshalableMap) (cid.Cid, error) {
	buf := new(bytes.Buffer)
	if err := rec.MarshalCBOR(buf); err != nil {
		return cid.Undef, err
	}

	pref := cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256)
	c, err := pref.Sum(buf.Bytes())
	if err != nil {
		return cid.Undef, err
	}

	blk, err := blocks.NewBlockWithCid(buf.Bytes(), c)
	if err != nil {
		return cid.Undef, err
	}
	if err := bs.Put(ctx, blk); err != nil {
		return cid.Undef, err
	}

	return c, nil
}

// collectTreeBlocks gathers the CIDs of all MST node blocks reachable from a
// tree root, plus the CIDs of all leaf (record) values.
func collectTreeBlocks(n *mst.Node, nodes map[cid.Cid]struct{}, leaves map[cid.Cid]struct{}) {
	if n == nil {
		return
	}
	if n.CID != nil {
		nodes[*n.CID] = struct{}{}
	}
	for _, e := range n.Entries {
		if e.Child != nil {
			collectTreeBlocks(e.Child, nodes, leaves)
		}
		if e.IsValue() && e.Value != nil {
			leaves[*e.Value] = struct{}{}
		}
	}
}

// computeRemovedCids returns the set of block CIDs that should be deleted
// from storage after a commit that moved the MST from prev to curr:
//
//   - MST node blocks reachable from prev but not from curr
//   - record blocks linked from prev but not from curr (updates/deletes)
//   - the previous commit block(s)
//   - blocks written by this commit (newBlocks) that ended up unlinked, eg a
//     record created and then deleted within the same batch
//
// newRoot (the new commit block) is always kept.
//
// This mirrors the reference PDS DataDiff removedCids computation, including
// its add/remove cancel-out for same-batch churn.
func computeRemovedCids(prev *mst.Node, curr *mst.Node, prevCommitCids []cid.Cid, newBlocks []cid.Cid, newRoot cid.Cid) []cid.Cid {
	prevNodes := map[cid.Cid]struct{}{}
	prevLeaves := map[cid.Cid]struct{}{}
	collectTreeBlocks(prev, prevNodes, prevLeaves)

	currNodes := map[cid.Cid]struct{}{}
	currLeaves := map[cid.Cid]struct{}{}
	collectTreeBlocks(curr, currNodes, currLeaves)

	linked := func(c cid.Cid) bool {
		if c == newRoot {
			return true
		}
		if _, ok := currNodes[c]; ok {
			return true
		}
		if _, ok := currLeaves[c]; ok {
			return true
		}
		return false
	}

	removed := map[cid.Cid]struct{}{}
	for c := range prevNodes {
		if !linked(c) {
			removed[c] = struct{}{}
		}
	}
	for c := range prevLeaves {
		if !linked(c) {
			removed[c] = struct{}{}
		}
	}
	for _, c := range prevCommitCids {
		if !linked(c) {
			removed[c] = struct{}{}
		}
	}
	// blocks written this commit that are not linked from the new root are
	// garbage (eg create+delete of the same rkey in one batch)
	for _, c := range newBlocks {
		if !linked(c) {
			removed[c] = struct{}{}
		}
	}

	out := make([]cid.Cid, 0, len(removed))
	for c := range removed {
		out = append(out, c)
	}
	return out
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
	rootcid, err := cid.Cast(urepo.Root)
	if err != nil {
		return nil, err
	}
	if swapCommit != nil && !swapCommit.matches(swapKey(rootcid)) {
		return nil, errInvalidSwap
	}

	// Stage blocks in memory until the whole batch is ready to commit.
	dbs := sqlite_blockstore.NewReadOnly(urepo.Did, rm.db)
	bs := recording_blockstore.New(dbs)

	// Use the signed commit for both previous-state fields, as the reference PDS
	// does. Legacy database revisions can be malformed or stale.
	previous, err := readRepoCommit(ctx, dbs, rootcid)
	if err != nil {
		return nil, err
	}
	prevDataLink := lexutil.LexLink(previous.Data)
	var since *string
	if isValidRev(previous.Rev) {
		since = &previous.Rev
	}

	var results []ApplyWriteResult
	var ops []*atp.Operation
	var entries []models.Record
	var newroot cid.Cid
	var rev string
	var removedCids []cid.Cid

	if err := rm.withRepo(ctx, urepo.Did, rootcid, func(r *atp.Repo) (cid.Cid, error) {
		// Authorize the entire batch under the write lock before persisting blocks.
		// Earlier operations in the batch affect whether a later write creates or updates.
		present := make(map[string]bool)
		for i := range writes {
			op := &writes[i]
			if op.Rkey == nil {
				if op.Type != OpTypeCreate {
					return cid.Undef, fmt.Errorf("invalid rkey")
				}
				op.Rkey = to.StringPtr(rm.clock.Next().String())
			}
			path := fmt.Sprintf("%s/%s", op.Collection, *op.Rkey)
			exists, seen := present[path]
			if !seen {
				existing, err := r.MST.Get([]byte(path))
				if err != nil {
					return cid.Undef, err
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
					return cid.Undef, err
				}
			}
			if op.SwapRecord != nil {
				existing, err := r.MST.Get([]byte(path))
				if err != nil {
					return cid.Undef, err
				}
				var current *cidutil.Key
				if existing != nil {
					current = swapKey(*existing)
				}
				if !op.SwapRecord.matches(current) {
					return cid.Undef, errInvalidSwap
				}
			}
			present[path] = op.Type != OpTypeDelete
		}

		// Snapshot the pre-write tree so we can compute which blocks this
		// commit supersedes (removedCids) after mutating.
		prevTree := r.MST.Copy()

		entries = make([]models.Record, 0, len(writes))
		for _, op := range writes {
			path := fmt.Sprintf("%s/%s", op.Collection, *op.Rkey)

			// validate the record key is actually valid
			_, err := atmos.ParseRecordKey(*op.Rkey)
			if err != nil {
				return cid.Undef, err
			}

			switch op.Type {
			case OpTypeCreate:
				// HACK: this fixes some type conversions, mainly around integers
				b, err := json.Marshal(*op.Record)
				if err != nil {
					return cid.Undef, err
				}
				out, err := lexdata.ParseJSON(b)
				if err != nil {
					return cid.Undef, err
				}
				mm := MarshalableMap(out)

				// HACK: if a record doesn't contain a $type, we can manually set it here based on the op's collection
				if mm["$type"] == "" {
					mm["$type"] = op.Collection
				}

				nc, err := putRecordBlock(ctx, bs, &mm)
				if err != nil {
					return cid.Undef, err
				}

				atpOp, err := atp.ApplyOp(&r.MST, path, &nc)
				if err != nil {
					return cid.Undef, err
				}
				ops = append(ops, atpOp)

				d, err := lexdata.EncodeCBOR(mm)
				if err != nil {
					return cid.Undef, err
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
					return cid.Undef, err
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

				atpOp, err := atp.ApplyOp(&r.MST, path, nil)
				if err != nil {
					return cid.Undef, err
				}
				ops = append(ops, atpOp)

				results = append(results, ApplyWriteResult{
					Type: to.StringPtr(OpTypeDelete.String()),
				})
			case OpTypeUpdate:
				// HACK: same hack as above for type fixes
				b, err := json.Marshal(*op.Record)
				if err != nil {
					return cid.Undef, err
				}
				out, err := lexdata.ParseJSON(b)
				if err != nil {
					return cid.Undef, err
				}
				mm := MarshalableMap(out)

				nc, err := putRecordBlock(ctx, bs, &mm)
				if err != nil {
					return cid.Undef, err
				}

				atpOp, err := atp.ApplyOp(&r.MST, path, &nc)
				if err != nil {
					return cid.Undef, err
				}
				ops = append(ops, atpOp)

				d, err := lexdata.EncodeCBOR(mm)
				if err != nil {
					return cid.Undef, err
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
		newroot, rev, commitErr = commitRepo(ctx, bs, r, urepo.SigningKey)
		if commitErr != nil {
			return cid.Undef, commitErr
		}
		if isValidRev(urepo.Rev) && rev <= urepo.Rev {
			return cid.Undef, fmt.Errorf("repository revision cannot advance beyond %s", urepo.Rev)
		}

		// Compute the blocks superseded by this commit, mirroring the
		// reference PDS: every MST node CID that was reachable before and is
		// not reachable now, every record CID that is no longer linked, the
		// previous commit block, and same-batch garbage (eg create+delete).
		var newBlocks []cid.Cid
		for _, blk := range bs.GetWriteLog() {
			newBlocks = append(newBlocks, blk.Cid())
		}
		removedCids = computeRemovedCids(prevTree.Root, r.MST.Root, []cid.Cid{rootcid}, newBlocks, newroot)

		return newroot, nil
	}); err != nil {
		return nil, err
	}

	// create a buffer for dumping our new cbor into
	buf := new(bytes.Buffer)

	// first write the car header to the buffer
	newrootCID, err := ipfscompat.FromIPFS(newroot)
	if err != nil {
		return nil, err
	}
	hb, err := carutil.Header(newrootCID)
	if err != nil {
		return nil, err
	}
	if _, err := buf.Write(hb); err != nil {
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

			ll := lexutil.LexLink(*op.Value)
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
				prev := lexutil.LexLink(*op.Prev)
				repoOp.Prev = &prev
			}

			repoOps = append(repoOps, repoOp)

			blk, err := dbs.Get(ctx, *op.Value)
			if err != nil {
				return nil, err
			}
			if err := carutil.WriteBlock(buf, blk.Cid().Bytes(), blk.RawData()); err != nil {
				return nil, err
			}
		} else if op.IsDelete() {
			ll := lexutil.LexLink(*op.Prev)
			repoOps = append(repoOps, &atproto.SyncSubscribeRepos_RepoOp{
				Action: "delete",
				Path:   op.Path,
				Cid:    nil,
				Prev:   &ll,
			})

			blk, err := dbs.Get(ctx, *op.Prev)
			if err != nil {
				return nil, err
			}
			if err := carutil.WriteBlock(buf, blk.Cid().Bytes(), blk.RawData()); err != nil {
				return nil, err
			}
		}
	}

	// write the writelog to the buffer
	for _, blk := range bs.GetWriteLog() {
		if err := carutil.WriteBlock(buf, blk.Cid().Bytes(), blk.RawData()); err != nil {
			return nil, err
		}
	}

	event := &events.XRPCStreamEvent{
		RepoCommit: &atproto.SyncSubscribeRepos_Commit{
			Repo:     urepo.Did,
			Blocks:   buf.Bytes(),
			Rev:      rev,
			Since:    since,
			Commit:   lexutil.LexLink(newroot),
			PrevData: &prevDataLink,
			Time:     time.Now().Format(time.RFC3339Nano),
			Ops:      repoOps,
			TooBig:   false,
		},
	}
	var s3Deletes []cidutil.Key
	write := func(tx *db.DB) error {
		persisted := sqlite_blockstore.New(urepo.Did, tx)
		for _, block := range bs.GetWriteLog() {
			if err := persisted.Put(ctx, block); err != nil {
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

func (rm *RepoMan) getRecordProof(ctx context.Context, urepo models.Repo, collection, rkey string) (cid.Cid, []blocks.Block, error) {
	commitCid, err := cid.Cast(urepo.Root)
	if err != nil {
		return cid.Undef, nil, err
	}

	dbs := rm.s.getBlockstore(urepo.Did)

	var proofBlocks []blocks.Block
	var recordCid *cid.Cid

	if err := rm.withRepo(ctx, urepo.Did, commitCid, func(r *atp.Repo) (cid.Cid, error) {
		path := collection + "/" + rkey

		// walk the cached in-memory tree to find the record and collect MST node CIDs on the path
		nodeCIDs := collectPathNodeCIDs(r.MST.Root, []byte(path))

		rc, getErr := r.MST.Get([]byte(path))
		if getErr != nil {
			return cid.Undef, getErr
		}
		if rc == nil {
			return cid.Undef, fmt.Errorf("record not found: %s", path)
		}
		recordCid = rc

		// read the commit block
		commitBlk, err := dbs.Get(ctx, commitCid)
		if err != nil {
			return cid.Undef, fmt.Errorf("reading commit block for proof: %w", err)
		}
		proofBlocks = append(proofBlocks, commitBlk)

		// read the MST nodes on the path
		for _, nc := range nodeCIDs {
			blk, err := dbs.Get(ctx, nc)
			if err != nil {
				return cid.Undef, fmt.Errorf("reading MST node for proof: %w", err)
			}
			proofBlocks = append(proofBlocks, blk)
		}

		// read the record block
		recordBlk, err := dbs.Get(ctx, *recordCid)
		if err != nil {
			return cid.Undef, fmt.Errorf("reading record block for proof: %w", err)
		}
		proofBlocks = append(proofBlocks, recordBlk)

		// read-only, return same root
		return commitCid, nil
	}); err != nil {
		return cid.Undef, nil, err
	}

	return commitCid, proofBlocks, nil
}

func collectPathNodeCIDs(n *mst.Node, key []byte) []cid.Cid {
	if n == nil {
		return nil
	}

	var cids []cid.Cid
	if n.CID != nil {
		cids = append(cids, *n.CID)
	}

	height := mst.HeightForKey(key)
	if height >= n.Height {
		// key is at or above this level, no need to descend
		return cids
	}

	// find the child node that covers this key
	childIdx := -1
	for i, e := range n.Entries {
		if e.IsChild() {
			childIdx = i
			continue
		}
		if e.IsValue() {
			if bytes.Compare(key, e.Key) <= 0 {
				break
			}
			childIdx = -1
		}
	}

	if childIdx >= 0 && n.Entries[childIdx].Child != nil {
		cids = append(cids, collectPathNodeCIDs(n.Entries[childIdx].Child, key)...)
	}

	return cids
}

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

// swapKey is the key of a CID read from the indigo repo, for comparing with
// a swap.
func swapKey(c cid.Cid) *cidutil.Key {
	k, err := cidutil.CastKey(c.Bytes())
	if err != nil {
		// go-cid produced it, so it is well-formed; no swap can name a
		// malformed CID, so compare as one no swap matches.
		k = cidutil.Key{}
	}
	return &k
}
