package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"time"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/metrics"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/recording_blockstore"
	"github.com/haileyok/cocoon/sqlite_blockstore"
	"github.com/jcalabro/atmos"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/atmos/api/lextypes"
	"github.com/jcalabro/atmos/cbor"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/jcalabro/atmos/mst"
	arepo "github.com/jcalabro/atmos/repo"
	"github.com/jcalabro/gt"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// openedRepo is a repo opened at one commit: its tree and the clock its next
// commit's rev is minted from.
type openedRepo struct {
	did   string
	tree  *mst.Tree
	data  cbor.CID // the tree root the opened commit names
	clock *atmos.TIDClock
}

type RepoMan struct {
	db    *db.DB
	s     *Server
	clock *atmos.TIDClock

	prefetching chan struct{} // holds the one write that prefetches
}

func NewRepoMan(s *Server) *RepoMan {
	clock := atmos.NewTIDClock(0)

	return &RepoMan{
		s:     s,
		db:    s.db,
		clock: clock,

		prefetching: make(chan struct{}, 1),
	}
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
	Type       OpType    `json:"$type"`
	Collection string    `json:"collection"`
	Rkey       *string   `json:"rkey,omitempty"`
	SwapRecord *repoSwap `json:"-"` // nil: unchecked
	// Upsert makes a create or update write the key whether or not it
	// holds a record (putRecord). Without it a create of a key that holds
	// a record, or an update of one that holds none, is refused.
	Upsert bool            `json:"-"`
	Record *MarshalableMap `json:"record,omitempty"`
	// prepared is a client's record, already checked and encoded. Writes
	// made inside the server leave it nil and set Record.
	prepared *preparedRecord
	// onePerSubject makes a create, alone in its batch, also delete the
	// account's other records in the collection with the same subject.
	onePerSubject bool
	// implied marks a delete added for onePerSubject. It needs no permission
	// of its own, as on the reference PDS: the new record replaces it.
	implied bool
}

// changesNothing reports whether the op leaves a record, nil if there is
// none, as it is.
func (op *Op) changesNothing(existing *cbor.CID) bool {
	if op.Type == OpTypeDelete {
		return existing == nil
	}
	return existing != nil && op.prepared != nil && op.prepared.cid == *existing
}

var errInvalidSwap = errors.New("InvalidSwap")

// swapError is a failed swapCommit or swapRecord, worded as the reference
// PDS words it. It names the current CID, so a client can retry without
// reading it again. It matches errInvalidSwap.
type swapError string

func (e swapError) Error() string { return string(e) }
func (e swapError) Unwrap() error { return errInvalidSwap }

// errInvalidWrite marks a create of a key that holds a record, or an
// update of a key that holds none. The reference PDS refuses both (its MST
// add and update throw), as a 500; cocoon answers 400 InvalidRequest.
var errInvalidWrite = errors.New("invalid write")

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
	key, err := atcrypto.ParsePrivateK256(signingKey)
	if err != nil {
		return cbor.CID{}, "", fmt.Errorf("parsing signing key: %w", err)
	}
	return commitRepoWith(bs, r, key)
}

func commitRepoWith(bs mst.BlockStore, r *openedRepo, key atcrypto.PrivateKey) (cbor.CID, string, error) {
	rev := r.clock.Next().String()
	commitCid, data, err := repocore.CommitTree(bs, r.tree, r.did, rev, key)
	if err != nil {
		return cbor.CID{}, "", err
	}
	r.data = data
	return commitCid, rev, nil
}

// errInvalidCollection marks a write whose collection, key or value is refused.
var errInvalidCollection = errors.New("invalid collection")

// maxWrites is the reference PDS's cap on one batch, and the most ops a
// relay accepts in one commit.
const maxWrites = 200

// invalidWriteError is a refused write with a message for the client. It
// matches errInvalidCollection.
type invalidWriteError string

func (e invalidWriteError) Error() string { return string(e) }
func (e invalidWriteError) Unwrap() error { return errInvalidCollection }

// maxCommitBytes is the lexicon's limit on a #commit's blocks. Relays drop a
// larger one, so its changes would never reach the network.
const maxCommitBytes = 2_000_000

var errCommitTooBig = invalidWriteError("Too many writes. Max event size: 2MB")

var errTooManyWrites = invalidWriteError(fmt.Sprintf("Too many writes. Max: %d", maxWrites))

// writeErrorMessage is the client message for a refused write, if any.
func writeErrorMessage(err error) *string {
	var iw invalidWriteError
	if errors.As(err, &iw) {
		return to.StringPtr(string(iw))
	}
	return nil
}

// checkWriteKeys refuses writes before the tree is touched, so a bad key is
// a 400 and not an MST error. Creates and updates need an NSID collection.
// A delete needs only a valid MST key: older cocoon accepted collections
// like "foo" or "a_b", and their records must stay deletable.
//
// It also sets a missing record $type to the collection and refuses one
// naming another collection, as prepareRecord does for a client's record.
func checkWriteKeys(writes []Op) error {
	if len(writes) > maxWrites {
		return errTooManyWrites
	}
	for _, op := range writes {
		switch op.Type {
		case OpTypeCreate, OpTypeUpdate, OpTypeDelete:
		default:
			return invalidWriteError("Action not supported: " + string(op.Type))
		}
		if op.Rkey != nil {
			if _, err := atmos.ParseRecordKey(*op.Rkey); err != nil {
				return fmt.Errorf("%w: %q is not a valid record key", errInvalidCollection, op.Collection+"/"+*op.Rkey)
			}
		}
		if op.Type == OpTypeDelete {
			if op.Rkey == nil || !mst.IsValidMstKey(op.Collection+"/"+*op.Rkey) {
				return fmt.Errorf("%w: %q is not a valid record key", errInvalidCollection, op.Collection+"/"+derefString(op.Rkey))
			}
			continue
		}
		if _, err := atmos.ParseNSID(op.Collection); err != nil {
			return fmt.Errorf("%w: %q is not an NSID", errInvalidCollection, op.Collection)
		}
		if op.Rkey == nil && op.Type != OpTypeCreate {
			return fmt.Errorf("%w: %s requires a record key", errInvalidCollection, op.Type)
		}
		if op.prepared == nil {
			if op.Record == nil {
				return fmt.Errorf("%w: %q has no record value", errInvalidCollection, op.Collection)
			}
			switch t, ok := (*op.Record)["$type"]; {
			case !ok:
				(*op.Record)["$type"] = op.Collection
			case t != op.Collection:
				return invalidWriteError(fmt.Sprintf("Invalid $type: expected %s, got %v", op.Collection, t))
			}
		}
		if op.Rkey != nil && !mst.IsValidMstKey(op.Collection+"/"+*op.Rkey) {
			return fmt.Errorf("%w: %q is not a valid record key", errInvalidCollection, op.Collection+"/"+*op.Rkey)
		}
	}
	return nil
}

func derefString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// errAccountTakenDown marks a write refused because the account is taken down.
type errAccountTakenDown struct{}

func (errAccountTakenDown) Error() string { return "account taken down" }

// errRepoGone marks a write refused because the account was deleted after
// the request was authenticated. The name and message are the reference's
// (actor-store.ts openDb).
var errRepoGone = errors.New("Repo not found")

func repoGoneError(e echo.Context) error {
	return e.JSON(400, map[string]string{"error": "NotFound", "message": errRepoGone.Error()})
}

// Serializes repository mutations within this server process.
func (s *Server) lockRepoWrite(did string) func() {
	return s.repoWriteLocks.lock(did)
}

// waitForRepoWrite is lockRepoWrite with a wait that ends with ctx. It costs a
// goroutine. A lock that can be waited for like that, a channel, hands over to
// whoever is next in line and not to whoever is running: several clients that
// write to one account got 8% less done with it.
func (s *Server) waitForRepoWrite(ctx context.Context, did string) (func(), error) {
	locked := make(chan func())
	go func() {
		unlock := s.lockRepoWrite(did)
		select {
		case locked <- unlock:
		case <-ctx.Done():
			unlock()
		}
	}()
	select {
	case unlock := <-locked:
		return unlock, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// treeGet is indigo's Tree.Get: an empty or over-long key is an error.
func treeGet(t *mst.Tree, path string) (*cbor.CID, error) {
	if len(path) == 0 || len(path) > 1024 {
		return nil, repocore.ErrInvalidKey
	}
	return t.Get(path)
}

func lexLink(c cbor.CID) lextypes.LexCIDLink { return lextypes.LexCIDLink{Link: c.String()} }

func (rm *RepoMan) applyWrites(ctx context.Context, urepo models.Repo, writes []Op, swapCommit *repoSwap, authorize func(collection, action string) error) ([]ApplyWriteResult, error) {
	results, _, err := rm.applyWritesMode(ctx, urepo, writes, swapCommit, authorize, false)
	return results, err
}

// applyWritesSkipNoop is applyWrites for putRecord and deleteRecord: when
// the writes change nothing (a record put with its current content, a
// delete of an absent record), it commits nothing, emits no event and
// returns results without a commit, as the reference PDS does for those
// endpoints. Like the reference it then ignores the swaps, so a retry of a
// write that went through succeeds. applyWrites itself, like the
// reference's, always commits.
func (rm *RepoMan) applyWritesSkipNoop(ctx context.Context, urepo models.Repo, writes []Op, swapCommit *repoSwap, authorize func(collection, action string) error) ([]ApplyWriteResult, error) {
	results, _, err := rm.applyWritesMode(ctx, urepo, writes, swapCommit, authorize, true)
	return results, err
}

// applyWritesMode returns the result of each write and the commit, nil if
// skipNoop found that there was nothing to commit.
func (rm *RepoMan) applyWritesMode(ctx context.Context, urepo models.Repo, writes []Op, swapCommit *repoSwap, authorize func(collection, action string) error, skipNoop bool) ([]ApplyWriteResult, *RepoCommit, error) {
	unlock, err := rm.s.lockRepo(ctx, urepo.Did)
	if err != nil {
		return nil, nil, err
	}
	defer unlock()
	for try := 1; ; try++ {
		results, commit, err := rm.applyLocked(ctx, urepo.Did, writes, swapCommit, authorize, skipNoop)
		if !errors.Is(err, errHeadMoved) || try == writeTries {
			return results, commit, err
		}
		rm.s.logger.Info("another process has written to a repo at the same time, so a write begins anew", "did", urepo.Did, "try", try)
	}
}

// writeTries is how often a write begins if other processes go on changing the repo.
const writeTries = 10

// applyLocked is applyWritesMode for a caller that holds the repo's lock. If the error is
// errHeadMoved, nothing is stored, and it can be called again: it reads everything anew,
// and compares the client's conditions with that.
func (rm *RepoMan) applyLocked(ctx context.Context, did string, writes []Op, swapCommit *repoSwap, authorize func(collection, action string) error, skipNoop bool) ([]ApplyWriteResult, *RepoCommit, error) {
	if err := rm.s.unpackRecentBlocks(ctx, rm.db, did); err != nil {
		return nil, nil, fmt.Errorf("moving the recent blocks: %w", err)
	}
	// A taken-down account cannot write, and writes within this process are
	// serialized by the write lock.
	current, err := rm.s.getRepoActorByDid(ctx, did)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil, errRepoGone
	}
	if err != nil {
		return nil, nil, err
	}
	if current.Repo.TakenDown() {
		return nil, nil, errAccountTakenDown{}
	}
	urepo := current.Repo
	rootcid, err := cbor.ParseCIDBytes(urepo.Root)
	if err != nil {
		return nil, nil, err
	}
	var swapErr error
	if swapCommit != nil && !swapCommit.matches(swapKey(rootcid)) {
		swapErr = swapError("Commit was at " + rootcid.String())
		if !skipNoop {
			return nil, nil, swapErr
		}
	}
	if err := checkWriteKeys(writes); err != nil {
		return nil, nil, err
	}
	if len(writes) == 1 && writes[0].onePerSubject {
		dups, err := sameSubject(ctx, rm.db, urepo.Did, writes[0])
		if err != nil {
			return nil, nil, err
		}
		writes = append(dups, writes...)
	}

	keys := make([]string, len(writes))
	for i := range writes {
		op := &writes[i]
		if op.Rkey == nil { // of a create: see checkWriteKeys
			op.Rkey = to.StringPtr(rm.clock.Next().String())
		}
		keys[i] = op.Collection + "/" + *op.Rkey
	}

	var results []ApplyWriteResult
	var previous *arepo.Commit
	var ops []*repocore.Op
	var buf []byte
	change := repoChange{did: urepo.Did}
	noop := false

	// stage makes the commit in memory. A refused write or one that changes
	// nothing must not change the stored head, so a repair is only staged too.
	stage := func(w *repoWrite) error {
		r := w.repo
		bs := recording_blockstore.New(w.base)
		results, ops, change.records, change.created = make([]ApplyWriteResult, 0, len(writes)), nil, make([]models.Record, 0, len(writes)), nil
		// Use the signed commit for both previous-state fields, as the reference PDS
		// does. Legacy database revisions can be malformed or stale.
		var err error
		if previous, err = readRepoCommit(bs, w.root); err != nil {
			return err
		}
		// Authorize the entire batch under the write lock before persisting blocks.
		// Earlier operations in the batch affect whether a later write creates or updates.
		present := make(map[string]bool)
		for i := range writes {
			op := &writes[i]
			path := keys[i]
			exists, seen := present[path]
			if !seen {
				existing, err := treeGet(r.tree, path)
				if err != nil {
					return err
				}
				exists = existing != nil
			}
			if op.Upsert && (op.Type == OpTypeCreate || op.Type == OpTypeUpdate) {
				op.Type = OpTypeCreate
				if exists {
					op.Type = OpTypeUpdate
				}
			}
			action := actionForOpType(op.Type)
			if authorize != nil && !op.implied {
				if err := authorize(op.Collection, action); err != nil {
					return err
				}
			}
			if swapErr != nil || op.SwapRecord != nil {
				existing, err := treeGet(r.tree, path)
				if err != nil {
					return err
				}
				if !skipNoop || !op.changesNothing(existing) {
					if swapErr != nil {
						return swapErr
					}
					var current *cidutil.Key
					at := "null"
					if existing != nil {
						current, at = swapKey(*existing), existing.String()
					}
					if !op.SwapRecord.matches(current) {
						return swapError("Record was at " + at)
					}
				}
			}
			switch {
			case op.Type == OpTypeCreate && exists:
				return fmt.Errorf("%w: a record already exists at %s", errInvalidWrite, path)
			case op.Type == OpTypeUpdate && !exists:
				return fmt.Errorf("%w: no record to update at %s", errInvalidWrite, path)
			}
			present[path] = op.Type != OpTypeDelete
		}

		// The tree before this batch, to find the blocks the commit supersedes.
		prevData := r.data
		var written []cbor.CID

		for i, op := range writes {
			path := keys[i]

			switch op.Type {
			case OpTypeCreate, OpTypeUpdate:
				rec := op.prepared
				if rec == nil {
					if rec, err = prepareRecordMap(*op.Record); err != nil {
						return err
					}
				}
				if err := bs.PutBlock(rec.cid, rec.cbor); err != nil {
					return err
				}
				written = append(written, rec.cid)

				atpOp, err := repocore.ApplyOp(r.tree, path, &rec.cid)
				if err != nil {
					return err
				}
				ops = append(ops, atpOp)

				change.created = append(change.created, atpOp.IsCreate())
				change.records = append(change.records, models.Record{
					Did:       urepo.Did,
					CreatedAt: rm.clock.Next().String(),
					Nsid:      op.Collection,
					Rkey:      *op.Rkey,
					Cid:       rec.cid.String(),
					Value:     rec.cbor,
				})

				results = append(results, ApplyWriteResult{
					Type:             to.StringPtr(op.Type.String()),
					Uri:              to.StringPtr("at://" + urepo.Did + "/" + op.Collection + "/" + *op.Rkey),
					Cid:              to.StringPtr(rec.cid.String()),
					ValidationStatus: rec.status,
				})
			case OpTypeDelete:
				// No Cid: indexRecords deletes the record.
				change.created = append(change.created, false)
				change.records = append(change.records, models.Record{
					Did:  urepo.Did,
					Nsid: op.Collection,
					Rkey: *op.Rkey,
				})

				atpOp, err := repocore.ApplyOp(r.tree, path, nil)
				if err != nil {
					return err
				}
				ops = append(ops, atpOp)

				results = append(results, ApplyWriteResult{
					Type: to.StringPtr(OpTypeDelete.String()),
				})
			default:
				// checkWriteKeys refuses these; never skip an op silently.
				return invalidWriteError("Action not supported: " + string(op.Type))
			}
		}

		if skipNoop && !slices.ContainsFunc(ops, func(op *repocore.Op) bool {
			return op.IsCreate() || op.IsUpdate() || op.IsDelete()
		}) {
			// The tree is untouched: no-op writes do not modify it.
			noop = true
			return nil
		}
		// One op per path, from its value in the previous commit to its
		// value in this one.
		ops = repocore.NetOps(ops)

		key, err := rm.s.signingKeys.of(urepo.Did, urepo.SigningKey)
		if err != nil {
			return fmt.Errorf("parsing signing key: %w", err)
		}
		newroot, rev, err := commitRepoWith(bs, r, key)
		if err != nil {
			return err
		}
		if isValidRev(w.rev) && rev <= w.rev {
			return fmt.Errorf("repository revision cannot advance beyond %s", w.rev)
		}
		change.oldRoot, change.newRoot, change.rev, change.blocks = w.root, newroot, rev, bs.GetWriteLog()
		diff, err := repocore.DiffTrees(bs, prevData, r.data, bs.Wrote)
		if err != nil {
			return err
		}
		var links repocore.LeafRefs
		if links, change.repeats, err = w.count(bs, diff, ops, written, newroot); err != nil {
			return err
		}
		if change.removed, err = repocore.Superseded(bs, diff, links, w.root, newroot, ops); err != nil {
			return err
		}
		buf, err = repocore.CommitCAR(bs, newroot, r.data, ops, change.removed)
		if err == nil && len(buf) > maxCommitBytes {
			err = errCommitTooBig
		}
		return err
	}

	// What a write needs to know about the parts of the tree that it doesn't read
	// holds while the repo is at CheckedRev. Otherwise it reads all of it.
	var w *repoWrite
	committed := false
	defer func() {
		if committed {
			return
		}
		if err := rm.saveCheck(ctx, urepo.Did, w); err != nil {
			rm.s.logger.Warn("could not store that a repo was checked", "did", urepo.Did, "error", err)
		}
	}()
	cold, err := readsDisk(func() (err error) {
		for whole := urepo.CheckedRev == "" || urepo.CheckedRev != urepo.Rev; ; whole = true {
			w, err = rm.openForWrite(ctx, urepo, rootcid, whole, keys)
			if err == nil {
				err = stage(w)
			}
			if (errors.Is(err, mst.ErrBlockNotFound) || treeUnlike(err)) && rm.headMoved(ctx, urepo) {
				return errHeadMoved
			}
			if err == nil || whole || !treeUnlike(err) {
				return err
			}
			rm.s.logger.Warn("a write found a part of its repo damaged and reads all of it", "did", urepo.Did, "rev", urepo.Rev, "error", err)
		}
	})
	if err != nil {
		if errors.Is(err, mst.ErrBlockNotFound) {
			rm.s.logger.Error("a write failed, as its repo lacks a block", "did", urepo.Did, "rev", urepo.Rev, "error", err)
		}
		return nil, nil, err
	}
	if noop {
		for i := range results {
			results[i].Type = to.StringPtr(*results[i].Type + "Result")
		}
		return results, nil, nil
	}

	repair := w.repair
	var since gt.Option[string]
	if isValidRev(previous.Rev) {
		since = gt.Some(previous.Rev)
	}

	// create the repo ops for the firehose from the tracked operations
	repoOps := make([]comatproto.SyncSubscribeRepos_RepoOp, 0, len(ops))
	for _, op := range ops {
		if op.IsCreate() || op.IsUpdate() {
			kind := "create"
			if op.IsUpdate() {
				kind = "update"
			}

			repoOp := comatproto.SyncSubscribeRepos_RepoOp{
				Action: kind,
				Path:   op.Path,
				CID:    gt.Some(lexLink(*op.Value)),
			}

			// Updates must advertise the superseded record CID: the lexicon
			// marks `prev` as required for update and delete frames, and
			// consumers (including the relay's op parser) reject an update
			// without it. A create has no previous value, so the field stays
			// unset.
			if op.IsUpdate() {
				repoOp.Prev = gt.Some(lexLink(*op.Prev))
			}

			repoOps = append(repoOps, repoOp)
		} else if op.IsDelete() {
			repoOps = append(repoOps, comatproto.SyncSubscribeRepos_RepoOp{
				Action: "delete",
				Path:   op.Path,
				Prev:   gt.Some(lexLink(*op.Prev)),
			})
		}
	}

	event := &firehose.Event{
		RepoCommit: &comatproto.SyncSubscribeRepos_Commit{
			Repo:     urepo.Did,
			Blocks:   buf,
			Rev:      change.rev,
			Since:    since,
			Commit:   lexLink(change.newRoot),
			PrevData: gt.Some(lexLink(previous.Data)),
			Time:     httpclient.FormatISO8601(time.Now()),
			Ops:      repoOps,
			TooBig:   false,
			Blobs:    nil, // deprecated, and always empty in the reference too
		},
	}
	change.events = []*firehose.Event{event}
	var s3Deletes []cidutil.Key
	var carriedMissing []carriedOverMissing
	write := func(ctx context.Context, tx *db.DB) error {
		var drops []models.Record
		if repair != nil {
			if err := repair.store(ctx, tx); err != nil {
				return err
			}
			drops = repair.deletes()
		}
		if err := change.moveHead(execIn(ctx, tx)); err != nil {
			return err
		}
		if err := change.storeBlocks(execIn(ctx, tx)); err != nil {
			return err
		}
		var err error
		s3Deletes, carriedMissing, err = indexRecords(ctx, tx, urepo.Did, change.rev, change.records, drops, change.created)
		if err != nil {
			return err
		}
		return change.deleteBlocks(execIn(ctx, tx), tx.Client().Dialector.Name() != "sqlite")
	}
	if cold {
		rm.prefetch(ctx, &change, w)
	}
	switch {
	case !urepo.Active():
		err = rm.db.Transaction(ctx, func(tx *db.DB) error { return write(ctx, tx) })
	case repair != nil:
		// Relays take the repaired head from #sync, then this #commit
		// against it. Both are stored with the write or not at all.
		var syncEvt *firehose.Event
		if syncEvt, err = repair.syncEvent(); err == nil {
			err = rm.s.evtpersister.persistWith(ctx, func(tx *db.DB) error { return write(ctx, tx) }, syncEvt, event)
		}
	default:
		err = rm.s.evtpersister.persistCommit(ctx, urepo.Did, change.size()+len(buf), event, write)
	}
	if err != nil {
		return nil, nil, err
	}
	committed = true
	if repair != nil {
		rm.s.logRepair(repair)
	}
	rm.s.queueS3Deletes(urepo.Did, s3Deletes)
	reportCarriedOverMissing(carriedMissing)

	for _, result := range results {
		if result.Type != nil {
			metrics.RepoOperations.WithLabelValues(*result.Type).Inc()
		}
	}

	commit := &RepoCommit{Cid: change.newRoot.String(), Rev: change.rev}
	for i := range results {
		results[i].Type = to.StringPtr(*results[i].Type + "Result")
		results[i].Commit = commit
	}

	return results, commit, nil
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

// Each transaction advances at most this many legacy records. Startup finishes
// all batches before serving. The cursor and rows commit together, allowing a
// failed upgrade to resume without treating a partial index as complete.
// This bounds record count, not bytes: the batch plus one lookahead record is
// loaded in memory, and legacy records can vary substantially in size.
const publicBlobBackfillBatch = 2048

// headCommitRev is the rev in the signed commit at did's head, or "" if that
// can't be read. repos.rev should be the same, but applyWrites doesn't trust it
// either.
func headCommitRev(ctx context.Context, tx *db.DB, did string) (string, error) {
	var repo models.Repo
	if err := tx.Raw(ctx, "SELECT root FROM repos WHERE did = ?", nil, did).Scan(&repo).Error; err != nil {
		return "", err
	}
	block, err := sqlite_blockstore.NewReadOnly(ctx, did, tx).GetRaw(repo.Root)
	if err != nil && !errors.Is(err, mst.ErrBlockNotFound) {
		return "", err
	}
	commit, err := repocore.DecodeCommit(block)
	if err != nil {
		return "", nil
	}
	return commit.Rev, nil
}

// advancePublicBlobIndex indexes the next batch of did's records. When they
// were written is not known, so their references get rev, which must be no
// earlier: a client that has the blobs up to a later rev has theirs. The index
// gets it too.
//
// Caller holds the repository write lock and supplies a write transaction.
func advancePublicBlobIndex(ctx context.Context, tx *db.DB, did, rev string) (bool, error) {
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
		if _, err := deletePublicBlobRefs(ctx, tx, did, record.Nsid, record.Rkey); err != nil {
			return false, err
		}
		if _, err := addPublicBlobRefs(ctx, tx, record, rev); err != nil {
			return false, err
		}
		state.Nsid, state.Rkey = record.Nsid, record.Rkey
	}
	state.Rev = rev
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
			rev, err := headCommitRev(ctx, tx, did)
			if err != nil {
				return err
			}
			complete, err = advancePublicBlobIndex(ctx, tx, did, rev)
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

// dateBlobRefs gives a rev to the references that an older version indexed
// without one; see advancePublicBlobIndex. They are in a partial index of
// their own, so once none is left a start costs one lookup.
func (s *Server) dateBlobRefs(ctx context.Context) error {
	if err := s.db.Exec(ctx, "CREATE INDEX IF NOT EXISTS idx_public_blob_refs_undated ON public_blob_refs (did) WHERE rev = ''", nil).Error; err != nil {
		return err
	}
	last := ""
	for {
		var dids []string
		if err := s.db.Raw(ctx, undatedBlobRefsQuery, nil, last).Scan(&dids).Error; err != nil {
			return err
		}
		if len(dids) == 0 {
			return nil
		}
		last = dids[0]
		rev, err := headCommitRev(ctx, s.db, last)
		if err != nil {
			return err
		}
		if err := s.db.Exec(ctx, "UPDATE public_blob_refs SET rev = ? WHERE did = ? AND rev = ''", nil, rev, last).Error; err != nil {
			return err
		}
	}
}

const undatedBlobRefsQuery = "SELECT did FROM public_blob_refs WHERE rev = '' AND did > ? ORDER BY did LIMIT 1"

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
	if migrator.HasColumn(&models.PublicBlobRef{}, "rev") {
		if err := s.dateBlobRefs(ctx); err != nil {
			return fmt.Errorf("dating blob references: %w", err)
		}
	}
	return s.migrateOlderWrites(ctx)
}

// migrateOlderWrites looks at each account that an older version may have written to:
// whether readers can trust its blocks' revs, and its blob index. It keeps what it has
// done after every few hundred accounts. The first start of this version on a large
// server can take many minutes on a slow disk, and may be killed for it.
func (s *Server) migrateOlderWrites(ctx context.Context) error {
	var left int64
	told := time.Now()
	for last, first := "", true; ; first = false {
		var accounts []olderWrite
		if err := s.db.Raw(ctx, olderWritesQuery, nil, last).Scan(&accounts).Error; err != nil {
			return err
		}
		if len(accounts) == 0 {
			return nil
		}
		if first && len(accounts) == olderWritesBatch {
			if err := s.db.Raw(ctx, "SELECT COUNT(*) FROM repos WHERE "+writtenByOlder, nil).Scan(&left).Error; err != nil {
				return err
			}
			s.logger.Info("checking what an older version wrote; this can take minutes on a slow disk, and a start that is stopped goes on where it was", "accounts", left)
		}
		if left > 0 && time.Since(told) >= tellProgress {
			told = time.Now()
			s.logger.Info("still checking what an older version wrote", "accountsLeft", left)
		}
		left -= int64(len(accounts))

		after := last
		last = accounts[len(accounts)-1].Did
		if err := s.migrateSinceFloor(ctx, after, last); err != nil {
			return fmt.Errorf("checking the stored blocks' revs: %w", err)
		}
		done := make([]string, 0, len(accounts))
		for _, a := range accounts {
			if s.repoGates.broken(a.Did) {
				// Its records are a mix of two repos. settleImport indexes them.
				continue
			}
			if err := s.catchUpPublicBlobIndex(ctx, a); err != nil {
				return err
			}
			done = append(done, a.Did)
		}
		// Nothing else looks at what an older version wrote.
		if err := s.db.Exec(ctx, "UPDATE repos SET written_rev = rev WHERE did IN ?", nil, done).Error; err != nil {
			return err
		}
	}
}

// olderWrite is an account that an older version may have written to since a
// version that knows repos.written_rev last did, or last started.
type olderWrite struct {
	Did, Rev string
	IndexRev *string // nil if the account has no public blob index
	Complete bool
}

// tellProgress is how often a migration that takes long says how far it is.
const tellProgress = time.Minute

const (
	writtenByOlder   = "repos.written_rev IS DISTINCT FROM repos.rev"
	olderWritesBatch = 500
)

var olderWritesQuery = `SELECT repos.did, COALESCE(repos.rev, '') AS rev, i.rev AS index_rev, COALESCE(i.complete, false) AS complete
	FROM repos LEFT JOIN public_blob_indices i ON i.did = repos.did
	WHERE ` + writtenByOlder + ` AND repos.did > ? ORDER BY repos.did LIMIT ` + strconv.Itoa(olderWritesBatch)

// indexOlderWrites keeps the accounts of olderWrite in a partial index of their
// own, so that a start which finds none reads nothing for each account. An older
// version fills it without knowing it. PostgreSQL goes through the table once
// instead: there an index on a column that each commit changes would keep those
// updates from being made in place (HOT).
//
// The index says IS NOT, which is the same: SQLite before 3.39 can't open a
// database whose schema says IS DISTINCT FROM.
func (s *Server) indexOlderWrites(ctx context.Context) error {
	if s.db.Client().Dialector.Name() == "postgres" {
		return nil
	}
	return s.db.Exec(ctx, "CREATE INDEX IF NOT EXISTS idx_repos_written_by_older ON repos (did) WHERE written_rev IS NOT rev", nil).Error
}

func (s *Server) catchUpPublicBlobIndex(ctx context.Context, a olderWrite) error {
	if a.IndexRev != nil && *a.IndexRev == a.Rev && a.Complete {
		return nil
	}
	// An older build that ran after this one changed records without
	// maintaining the index: its revision no longer matches. Rebuild it
	// rather than trust references that may be missing.
	if a.IndexRev != nil && *a.IndexRev != a.Rev {
		s.logger.Warn("public blob index is behind the repository, rebuilding", "did", a.Did, "indexRev", *a.IndexRev, "repoRev", a.Rev)
		if err := s.db.Transaction(ctx, func(tx *db.DB) error {
			for _, model := range []any{&models.PublicBlobRef{}, &models.PublicBlobIndex{}} {
				if err := tx.Client().WithContext(ctx).Where("did = ?", a.Did).Delete(model).Error; err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return fmt.Errorf("resetting public blob index for %s: %w", a.Did, err)
		}
	}
	if err := s.preparePublicBlobIndex(ctx, a.Did); err != nil {
		return fmt.Errorf("indexing public blobs for %s: %w", a.Did, err)
	}
	return nil
}

// deletePublicBlobRefs takes a record out of the index and returns the blobs
// the index had for it. In a complete index they are those in its value.
func deletePublicBlobRefs(ctx context.Context, tx *db.DB, did, nsid, rkey string) ([]cidutil.Key, error) {
	texts, err := tx.Strings(ctx, "DELETE FROM public_blob_refs WHERE did = ? AND nsid = ? AND rkey = ? RETURNING blob_cid", did, nsid, rkey)
	if err != nil {
		return nil, err
	}
	var cids []cidutil.Key
	for _, text := range texts {
		c, err := cidutil.DecodeKey(text)
		if err != nil {
			return nil, fmt.Errorf("indexed blob %q: %w", text, err)
		}
		cids = append(cids, c)
	}
	return cids, nil
}

const storeRecordSQL = "INSERT INTO records (did, created_at, nsid, rkey, cid, backlink, value) VALUES (?, ?, ?, ?, ?, ?, ?) " +
	"ON CONFLICT (did, nsid, rkey) DO UPDATE SET created_at = excluded.created_at, cid = excluded.cid, backlink = excluded.backlink, value = excluded.value"

// storeRecord does what gorm's Create does for a Record that may exist already.
func storeRecord(ctx context.Context, tx *db.DB, r models.Record) error {
	if err := r.BeforeCreate(nil); err != nil {
		return err
	}
	_, err := tx.Do(ctx, storeRecordSQL, r.Did, r.CreatedAt, r.Nsid, r.Rkey, r.Cid, r.Backlink, r.Value)
	return err
}

const newRecordSQL = "INSERT INTO records (did, created_at, nsid, rkey, cid, backlink, value) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (did, nsid, rkey) DO NOTHING"

// storeNewRecord stores a record that names no blobs at a key without a record, and tells
// whether it did: any other it leaves alone. Such a key has nothing in the index of
// blobs, as who deletes a record there deletes its blobs' rows too, and one that an older
// version has left behind is made anew.
func storeNewRecord(ctx context.Context, tx *db.DB, r models.Record) (bool, error) {
	blobs, err := storedBlobCids(r)
	if err != nil || len(blobs) > 0 {
		return false, err
	}
	if err := r.BeforeCreate(nil); err != nil {
		return false, err
	}
	n, err := tx.Do(ctx, newRecordSQL, r.Did, r.CreatedAt, r.Nsid, r.Rkey, r.Cid, r.Backlink, r.Value)
	return n == 1, err
}

// addPublicBlobRefs indexes a record that is not in the index, and returns the
// blobs it names.
func addPublicBlobRefs(ctx context.Context, tx *db.DB, record models.Record, rev string) ([]cidutil.Key, error) {
	cids, err := storedBlobCids(record)
	if err != nil {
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

// maxCountedRefs is how many references to a blob a write counts to correct the
// blob's ref_count. Some accounts name the same one in every record. With more it
// follows the commit's changes, and is at least this.
const maxCountedRefs = 1000

// indexRecords applies a commit's record changes to the records table, the
// public blob index and blob reference counts, and frees blobs left
// unreferenced. entries are the writes, in batch order (a Cid of "" deletes the
// record). drops are records a repair removes from the tree (deleted like
// entries, at keys no write can name). Writes and drops are counted together,
// so a blob a write reuses keeps its reference when a drop releases it. It
// returns the blobs whose S3 objects to delete once the transaction commits,
// and the writes' carried-over references to blobs the account does not store.
// rev is the commit's: the index is marked as up to date with it. created tells for each
// of entries whether the tree had no record at its key. Most of those need no look into
// the index, which is a page from the disk for an account that isn't in memory.
//
// Call it in the transaction that stores the commit, and fail that transaction
// if it fails: it may have done half of its work. On SQLite the transaction has
// to hold the write lock already, as one begun with sqliteDSN's settings does.
// indexRecords reads before it writes, and SQLite fails the first write of a
// transaction if another connection has committed since it began to read.
func indexRecords(ctx context.Context, tx *db.DB, did, rev string, entries, drops []models.Record, created []bool) ([]cidutil.Key, []carriedOverMissing, error) {
	var s3Deletes []cidutil.Key
	var missing []carriedOverMissing
	// The index gets the commit's rev. This finds out on the way whether it is
	// complete, as it is unless an older version left the account without one.
	marked, err := tx.Do(ctx, "UPDATE public_blob_indices SET rev = ? WHERE did = ? AND complete", rev, did)
	if err != nil {
		return nil, nil, err
	}
	complete := marked == 1
	if !complete {
		if complete, err = advancePublicBlobIndex(ctx, tx, did, rev); err != nil {
			return nil, nil, err
		}
	}
	deltas := make(map[cidutil.Key]int)
	keep := make(map[cidutil.Key]bool)
	// The committed version's refs, from a path's first write in the
	// batch: a later write's previous version may be one this batch wrote.
	committed := make(map[string][]cidutil.Key)
	// A path written more than once commits one record: keep the
	// carried-over missing refs of its last write only, and none for a
	// path the batch ends by deleting.
	var paths []string
	pathMissing := make(map[string][]carriedOverMissing)
	for i, entry := range slices.Concat(entries, drops) {
		if entry.Did != did {
			return nil, nil, fmt.Errorf("record DID does not match repository")
		}
		var stored bool
		var previous []cidutil.Key
		if i < len(created) && created[i] {
			if stored, err = storeNewRecord(ctx, tx, entry); err != nil {
				return nil, nil, err
			}
		}
		if !stored {
			if previous, err = deletePublicBlobRefs(ctx, tx, did, entry.Nsid, entry.Rkey); err != nil {
				return nil, nil, err
			}
		}
		if !complete {
			// The index may not have come to this record yet.
			var old models.Record
			if err := tx.Raw(ctx, "SELECT value FROM records WHERE did = ? AND nsid = ? AND rkey = ?", nil, did, entry.Nsid, entry.Rkey).Scan(&old).Error; err != nil {
				return nil, nil, err
			}
			old.Did, old.Nsid, old.Rkey = did, entry.Nsid, entry.Rkey
			if previous, err = storedBlobCids(old); err != nil {
				return nil, nil, err
			}
		}
		for _, c := range previous {
			deltas[c]--
		}
		path := entry.Nsid + "/" + entry.Rkey
		if _, seen := committed[path]; !seen {
			committed[path] = previous
			paths = append(paths, path)
		}
		pathMissing[path] = nil
		if stored {
			continue
		}
		if entry.Cid == "" {
			if _, err := tx.Do(ctx, "DELETE FROM records WHERE did = ? AND nsid = ? AND rkey = ?", entry.Did, entry.Nsid, entry.Rkey); err != nil {
				return nil, nil, err
			}
			continue
		}
		if pathMissing[path], err = verifyRecordBlobs(ctx, tx, entry, committed[path]); err != nil {
			return nil, nil, err
		}
		current, err := addPublicBlobRefs(ctx, tx, entry, rev)
		if err != nil {
			return nil, nil, err
		}
		if err := storeRecord(ctx, tx, entry); err != nil {
			return nil, nil, err
		}
		for _, c := range current {
			deltas[c]++
			keep[c] = true
		}
	}
	for _, path := range paths {
		missing = append(missing, pathMissing[path]...)
	}
	if err := tetherBlobs(ctx, tx, did, keep); err != nil {
		return nil, nil, err
	}
	// Apply the batch's net change before removing any unused payloads.
	for c, delta := range deltas {
		if !complete {
			// Legacy counts can be wrong. Never GC from a partial index.
			if err := tx.Exec(ctx, "UPDATE blobs SET ref_count = ref_count + ? WHERE did = ? AND cid = ?", nil, delta, did, c.Bytes()).Error; err != nil {
				return nil, nil, err
			}
			continue
		}
		var count int
		if err := tx.Raw(ctx, "SELECT COUNT(*) FROM (SELECT 1 FROM public_blob_refs WHERE did = ? AND blob_cid = ? LIMIT ?) AS refs", nil, did, c.String(), maxCountedRefs).Scan(&count).Error; err != nil {
			return nil, nil, err
		}
		refs := gorm.Expr("?", count)
		if count == maxCountedRefs { // or more
			refs = gorm.Expr("CASE WHEN ref_count + ? > ? THEN ref_count + ? ELSE ? END", delta, count, delta, count)
		}
		if err := tx.Exec(ctx, "UPDATE blobs SET ref_count = ? WHERE did = ? AND cid = ?", nil, refs, did, c.Bytes()).Error; err != nil {
			return nil, nil, err
		}
		// As in the reference PDS, keep uploads named by any create or
		// update even if a later write in this batch removes the link.
		if count > 0 || keep[c] {
			continue
		}
		// A blob a space record still names keeps its bytes.
		if inSpaces, err := blobInSpaces(tx.Client().WithContext(ctx), did, c.String()); err != nil {
			return nil, nil, err
		} else if inSpaces {
			continue
		}
		inS3, err := deleteUnreferencedBlob(tx.Client(), did, c)
		if err != nil {
			return nil, nil, err
		}
		if inS3 {
			s3Deletes = append(s3Deletes, c)
		}
	}
	return s3Deletes, missing, nil
}

// swapKey is the key of a CID read from the repo, for comparing with a swap.
func swapKey(c cbor.CID) *cidutil.Key {
	k := cidutil.KeyOf(c)
	return &k
}
