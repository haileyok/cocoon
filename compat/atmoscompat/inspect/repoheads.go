package inspect

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"

	atp "github.com/bluesky-social/indigo/atproto/repo"
	imst "github.com/bluesky-social/indigo/atproto/repo/mst"
	"github.com/haileyok/cocoon/internal/recentblocks"
	"github.com/haileyok/cocoon/internal/repocore"
	blocks "github.com/ipfs/go-block-format"
	"github.com/ipfs/go-cid"
	"github.com/jcalabro/atmos"
	acbor "github.com/jcalabro/atmos/cbor"
	amst "github.com/jcalabro/atmos/mst"
	arepo "github.com/jcalabro/atmos/repo"
)

// Repo-head categories. Each repo's current commit (repos.root) and the MST
// under it are loaded twice, with indigo (what cocoon runs today) and with
// atmos (what Step 5 moves to), from that repo's rows in the blocks table.
const (
	// Commits whose decode outcome or decoded fields differ between indigo
	// and atmos, or that atmos re-encodes to different bytes.
	KeyHeadCommitDiffers = "repo-heads/commit-atmos-differs"
	// Commits indigo's VerifyStructure refuses (version 3, a signature, a
	// valid DID and TID rev). cocoon must keep that check after Step 5.
	KeyHeadCommitStructure = "repo-heads/commit-structure-invalid"
	// MSTs atmos cannot fully load, or whose recomputed root differs from
	// the commit's data CID. atmos refuses non-canonical trees indigo reads.
	KeyHeadMSTAtmosLoad = "repo-heads/mst-atmos-load-fails"
	// MSTs whose leaves (key and value CID) differ between indigo and atmos.
	KeyHeadMSTDiffers = "repo-heads/mst-leaves-differ"
	// Repos whose records table rows (collection/rkey and CID) differ from
	// the MST leaves. Informational: the record index should mirror the tree.
	KeyHeadRecordsDiffer = "repo-heads/records-table-differs"

	// Heads cocoon repairs on the next write (or recommit), by the problem
	// repocore.CheckTree finds. A head can be in several.
	//
	// An entry-less root over the real top node (indigo kept an emptied
	// root's height). Repair keeps every leaf.
	KeyHeadRepairUntrimmedRoot = "repo-heads/repair-untrimmed-root"
	// A node compressing a key less than it shares with the previous key
	// (old imports). Repair keeps every leaf.
	KeyHeadRepairNonMaximalPrefix = "repo-heads/repair-non-maximal-prefix"
	// Keys atmos refuses (eg "bad coll/k1"). Repair DROPS these records.
	KeyHeadRepairInvalidKeys = "repo-heads/repair-invalid-keys"
	// Heads atmos refuses that the repair cannot fix: misordered keys, a
	// tree the lenient walk cannot read (a missing node), or a refusal
	// CheckTree finds no reason for. Writes to these keep failing.
	KeyHeadRepairImpossible = "repo-heads/repair-impossible"
	// Informational: heads with valid MST keys whose collection is not an
	// NSID (eg "foo/k1"), which older cocoon accepted. atmos loads them and
	// they are not repaired; they can be deleted but not created again.
	KeyHeadNonNSIDCollections = "repo-heads/non-nsid-collections"
)

type repoHead struct {
	did  string
	root []byte
}

func (in *inspector) placeholder() string {
	if in.dialect == Postgres {
		return "$1"
	}
	return "?"
}

func (in *inspector) repoHeads() error {
	for _, t := range []string{"repos", "blocks", "records"} {
		ok, err := in.tableExists(t)
		if err != nil || !ok {
			return err
		}
	}
	// Collect the heads first: the transaction has one connection, so the
	// per-repo queries cannot run while this result set is open.
	var heads []repoHead
	if err := in.scan("repos", "SELECT did, root FROM repos", func(rows *sql.Rows) error {
		var h repoHead
		if err := rows.Scan(&h.did, &h.root); err != nil {
			return err
		}
		heads = append(heads, h)
		return nil
	}); err != nil {
		return err
	}
	for _, h := range heads {
		if err := in.repoHead(h); err != nil {
			return fmt.Errorf("repo %s: %w", h.did, err)
		}
	}
	return nil
}

// recent adds to store the blocks that are only in the repo's row of recent_blocks.
func (in *inspector) recent(h repoHead, store map[string][]byte) error {
	if ok, err := in.hasTable("recent_blocks"); err != nil || !ok {
		return err
	}
	var root, data []byte
	err := in.tx.QueryRowContext(in.ctx, "SELECT root, data FROM recent_blocks WHERE did = "+in.placeholder(), h.did).Scan(&root, &data)
	if errors.Is(err, sql.ErrNoRows) || err == nil && !bytes.Equal(root, h.root) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("querying recent_blocks: %w", err)
	}
	row, err := recentblocks.Decode(root, data)
	if err != nil {
		return nil // blocks says so, and the head can't be loaded without them
	}
	for _, e := range row.Entries {
		store[string(e.CID.Bytes())] = e.Data
	}
	return nil
}

func (in *inspector) repoHead(h repoHead) error {
	if len(h.root) == 0 {
		// An account whose repo was never initialized has no head.
		return nil
	}
	commitCat := in.cat(KeyHeadCommitDiffers)
	structCat := in.cat(KeyHeadCommitStructure)
	loadCat := in.cat(KeyHeadMSTAtmosLoad)
	leafCat := in.cat(KeyHeadMSTDiffers)
	recCat := in.cat(KeyHeadRecordsDiffer)

	store := map[string][]byte{}
	rows, err := in.tx.QueryContext(in.ctx, "SELECT cid, value FROM blocks WHERE did = "+in.placeholder(), h.did)
	if err != nil {
		return fmt.Errorf("querying blocks: %w", err)
	}
	for rows.Next() {
		var c, v []byte
		if err := rows.Scan(&c, &v); err != nil {
			rows.Close()
			return err
		}
		store[string(c)] = v
	}
	if err := rows.Close(); err != nil {
		return err
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if err := in.recent(h, store); err != nil {
		return err
	}

	id := "repo " + h.did
	commitCat.Scanned++
	commitBytes, ok := store[string(h.root)]
	if !ok {
		commitCat.flag("commit block missing", id)
		return nil
	}
	var ic atp.Commit
	ierr := ic.UnmarshalCBOR(bytes.NewReader(commitBytes))
	ac, aerr := arepo.DecodeCommitCBOR(commitBytes)
	switch {
	case ierr != nil && aerr != nil:
		commitCat.flag("neither decodes", id)
		return nil
	case ierr != nil:
		commitCat.flag("only atmos decodes", id)
		return nil
	case aerr != nil:
		commitCat.flag("only indigo decodes: "+aerr.Error(), id)
		return nil
	}
	if reason := commitFieldsDiffer(&ic, ac, commitBytes); reason != "" {
		commitCat.flag(reason, id)
	}
	structCat.Scanned++
	if err := ic.VerifyStructure(); err != nil {
		structCat.flag(err.Error(), id)
	}

	// indigo leaves.
	tiny := atp.NewTinyBlockstore()
	astore := amst.NewMemBlockStore()
	for k, v := range store {
		ic, err := cid.Cast([]byte(k))
		if err == nil {
			blk, berr := blocks.NewBlockWithCid(v, ic)
			if berr == nil {
				_ = tiny.Put(in.ctx, blk)
			}
		}
		if ac, err := acbor.ParseCIDBytes([]byte(k)); err == nil {
			_ = astore.PutBlock(ac, v)
		}
	}
	ileaves := map[string]string{}
	var ileafErr error
	if itree, err := imst.LoadTreeFromStore(in.ctx, tiny, ic.Data); err != nil {
		ileafErr = err
	} else if itree.IsPartial() {
		// indigo loads a tree with missing nodes as partial and its Walk
		// skips the missing subtrees; atmos refuses it. Count it as a
		// failed load so a gap is reported, not hidden.
		ileafErr = fmt.Errorf("indigo loads a partial tree")
	} else {
		ileafErr = itree.Walk(func(key []byte, val cid.Cid) error {
			ileaves[string(key)] = string(val.Bytes())
			return nil
		})
	}

	// atmos leaves.
	loadCat.Scanned++
	aleaves := map[string]string{}
	atree := amst.LoadTree(astore, ac.Data)
	aleafErr := atree.LoadAll()
	if aleafErr == nil {
		aleafErr = atree.Walk(func(key string, val acbor.CID) error {
			aleaves[key] = string(val.Bytes())
			return nil
		})
	}
	if aleafErr != nil {
		loadCat.flag(aleafErr.Error(), id)
	} else if root, err := atree.RootCID(); err != nil {
		loadCat.flag("recomputing root: "+err.Error(), id)
	} else if root != ac.Data {
		loadCat.flag("recomputed root differs from commit data", id)
	}

	in.repairCheck(astore, ac.Data, aleafErr, id)

	leafCat.Scanned++
	switch {
	case ileafErr != nil && aleafErr != nil:
		// Both refuse; the load category already counts atmos's refusal.
	case ileafErr != nil:
		leafCat.flag("only atmos loads: "+ileafErr.Error(), id)
	case aleafErr != nil:
		leafCat.flag("only indigo loads", id)
	default:
		if reason := diffLeaves(ileaves, aleaves); reason != "" {
			leafCat.flag(reason, id)
		}
	}

	// Record index against the tree indigo loaded (what cocoon serves today).
	if ileafErr != nil {
		return nil
	}
	recCat.Scanned++
	idx := map[string]string{}
	rrows, err := in.tx.QueryContext(in.ctx, "SELECT nsid, rkey, cid FROM records WHERE did = "+in.placeholder(), h.did)
	if err != nil {
		return fmt.Errorf("querying records: %w", err)
	}
	for rrows.Next() {
		var nsid, rkey, cs string
		if err := rrows.Scan(&nsid, &rkey, &cs); err != nil {
			rrows.Close()
			return err
		}
		c, err := cid.Decode(cs)
		if err != nil {
			idx[nsid+"/"+rkey] = "unparseable:" + cs
			continue
		}
		idx[nsid+"/"+rkey] = string(c.Bytes())
	}
	if err := rrows.Close(); err != nil {
		return err
	}
	if err := rrows.Err(); err != nil {
		return err
	}
	if reason := diffLeaves(ileaves, idx); reason != "" {
		recCat.flag(reason, id)
	}
	return nil
}

// repairCheck counts the head in the categories of what the repair (server
// repairRepoHead) would do with it. loadErr is atmos's strict load result.
func (in *inspector) repairCheck(store amst.BlockStore, data acbor.CID, loadErr error, id string) {
	untrimmed := in.cat(KeyHeadRepairUntrimmedRoot)
	prefix := in.cat(KeyHeadRepairNonMaximalPrefix)
	invalid := in.cat(KeyHeadRepairInvalidKeys)
	impossible := in.cat(KeyHeadRepairImpossible)
	untrimmed.Scanned++
	prefix.Scanned++
	invalid.Scanned++
	impossible.Scanned++
	tc, err := repocore.CheckTree(store, data)
	if err != nil {
		if loadErr != nil {
			impossible.flag("unreadable: "+err.Error(), id)
		}
		return
	}
	nonNSID := in.cat(KeyHeadNonNSIDCollections)
	nonNSID.Scanned++
	var odd []string
	for _, l := range tc.Leaves {
		coll, _, _ := strings.Cut(l.Key, "/")
		if _, err := atmos.ParseNSID(coll); err != nil && amst.IsValidMstKey(l.Key) {
			odd = append(odd, l.Key)
		}
	}
	if len(odd) > 0 {
		nonNSID.flag(fmt.Sprintf("%d keys, eg %q", len(odd), odd[0]), id)
	}
	if tc.UntrimmedRoot {
		untrimmed.flag("", id)
	}
	if tc.NonMaximalPrefix {
		prefix.flag("", id)
	}
	if len(tc.InvalidKeys) > 0 {
		invalid.flag(fmt.Sprintf("%d keys, eg %q", len(tc.InvalidKeys), tc.InvalidKeys[0]), id)
	}
	switch {
	case tc.Repairable() != nil:
		impossible.flag("misordered keys", id)
	case loadErr != nil && !tc.NeedsRepair():
		impossible.flag("atmos refuses, no known problem: "+loadErr.Error(), id)
	}
}

// commitFieldsDiffer compares the fields both libraries decoded and checks
// that atmos re-encodes the commit to the stored bytes.
func commitFieldsDiffer(ic *atp.Commit, ac *arepo.Commit, stored []byte) string {
	switch {
	case ic.DID != ac.DID:
		return "did differs"
	case ic.Rev != ac.Rev:
		return "rev differs"
	case ic.Version != ac.Version:
		return "version differs"
	case !bytes.Equal(ic.Data.Bytes(), ac.Data.Bytes()):
		return "data differs"
	case !bytes.Equal(ic.Sig, ac.Sig):
		return "sig differs"
	}
	iprev, aprev := ic.Prev != nil, ac.Prev != nil
	if iprev != aprev || (iprev && !bytes.Equal(ic.Prev.Bytes(), ac.Prev.Bytes())) {
		return "prev differs"
	}
	enc, err := ac.EncodeCBOR()
	if err != nil {
		return "atmos re-encode fails: " + err.Error()
	}
	if !bytes.Equal(enc, stored) {
		return "atmos re-encodes to different bytes"
	}
	return ""
}

// diffLeaves describes how two key→CID maps differ: counts of keys only in
// one, keys whose value differs, and the first few such keys.
func diffLeaves(want, got map[string]string) string {
	var onlyWant, onlyGot, changed []string
	for k, v := range want {
		gv, ok := got[k]
		switch {
		case !ok:
			onlyWant = append(onlyWant, k)
		case gv != v:
			changed = append(changed, k)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			onlyGot = append(onlyGot, k)
		}
	}
	if len(onlyWant)+len(onlyGot)+len(changed) == 0 {
		return ""
	}
	sort.Strings(onlyWant)
	sort.Strings(onlyGot)
	sort.Strings(changed)
	first := func(s []string) string {
		if len(s) == 0 {
			return "-"
		}
		return s[0]
	}
	return fmt.Sprintf("%d only in first (e.g. %s), %d only in second (e.g. %s), %d differ (e.g. %s)",
		len(onlyWant), first(onlyWant), len(onlyGot), first(onlyGot), len(changed), first(changed))
}
