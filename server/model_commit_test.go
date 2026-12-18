package server

import (
	"bytes"
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/internal/repomodel"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/recording_blockstore"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/mst"
)

// storedBlock is a row of blocks.
type storedBlock struct {
	rev  string
	data string
}

func (w *world) blockRows(did string) map[cbor.CID]storedBlock {
	rows, err := allBlocks(w.mdb.gdb, did)
	w.must(err, "load blocks")
	blocks := make(map[cbor.CID]storedBlock, len(rows))
	for _, b := range rows {
		c, err := cbor.ParseCIDBytes(b.Cid)
		w.must(err, "parse a block's CID")
		blocks[c] = storedBlock{b.Rev, string(b.Value)}
	}
	return blocks
}

// wholeCommit works out what a commit has to be by reading the whole tree, with
// no cache, count or index to go by: the #commit's blocks, and the rows of blocks
// after it. A block is deleted only if no key of the new tree holds it. head is
// the signed commit that the server made, as no two signatures are the same.
func (w *world) wholeCommit(a *mAccount, before map[cbor.CID]storedBlock, ws []resolvedWrite, rev string, head []byte) ([]byte, map[cbor.CID]storedBlock) {
	base := mst.NewMemBlockStore()
	for c, b := range before {
		w.must(base.PutBlock(c, []byte(b.data)), "copy a block")
	}
	root, err := cbor.ParseCIDBytes([]byte(a.root))
	w.must(err, "parse root")
	prev, err := repocore.ReadCommit(base, root)
	w.must(err, "read the previous commit")
	bs := recording_blockstore.New(base)
	tree := mst.LoadTree(bs, prev.Data)
	w.must(tree.LoadAll(), "load the previous tree")
	var ops []*repocore.Op
	for _, rw := range ws {
		var val *cbor.CID
		if rw.Action != "delete" {
			c := cbor.ComputeCID(cbor.CodecDagCBOR, rw.rec.cbor)
			w.must(bs.PutBlock(c, rw.rec.cbor), "put a record")
			val = &c
		}
		op, err := repocore.ApplyOp(tree, rw.path(), val)
		w.must(err, "apply an op")
		ops = append(ops, op)
	}
	ops = repocore.NetOps(ops)
	data, err := tree.WriteBlocks(bs)
	w.must(err, "write the tree")
	commit := cbor.ComputeCID(cbor.CodecDagCBOR, head)
	w.must(bs.PutBlock(commit, head), "put the commit")
	made, err := repocore.ReadCommit(bs, commit)
	w.must(err, "read the commit")
	if made.DID != a.did || made.Rev != rev || made.Data != data {
		w.failf("%s: the commit is for %s at %s with the tree %s, want rev %s and %s", a.did, made.DID, made.Rev, made.Data, rev, data)
	}
	removed, err := repocore.RemovedBlocks(bs, tree, prev.Data, data, root, commit, ops)
	w.must(err, "find removed blocks")
	car, err := repocore.CommitCAR(bs, commit, data, ops, removed)
	w.must(err, "write the commit's CAR")
	after := maps.Clone(before)
	for _, b := range bs.GetWriteLog() {
		after[b.CID] = storedBlock{rev, string(b.Data)}
	}
	for _, c := range removed {
		delete(after, c)
	}
	return car, after
}

// commitCheck is a write about to be made, to be compared with wholeCommit's.
type commitCheck struct {
	w      *world
	a      mAccount // before the write
	before map[cbor.CID]storedBlock
	seq    int64
}

func (w *world) beforeCommit(a *mAccount) *commitCheck {
	if a.broken {
		return nil // the write repairs the tree first
	}
	return &commitCheck{w: w, a: *a, before: w.blockRows(a.did), seq: w.storedSeq()}
}

// check compares the commit the server made of ws, after which the account is a,
// with wholeCommit's: the same tree, the same #commit blocks and the same rows.
func (k *commitCheck) check(a *mAccount, ws []resolvedWrite, counts map[string]int) {
	if k == nil || a.rev == k.a.rev {
		return
	}
	w := k.w
	// A create can first delete the account's other records of the same subject,
	// also one at its own key. The #commit's ops are in the order of the first
	// op on each key.
	implied := func(path string) bool {
		i := slices.IndexFunc(ws, func(rw resolvedWrite) bool { return rw.path() == path })
		return k.a.recs[path] != nil && (i < 0 || ws[i].Action == "create" && len(ws) == 1)
	}
	var first []resolvedWrite
	var sent []byte
	w.must(w.s.evtpersister.Playback(context.Background(), k.seq, func(evt *firehose.Event) error {
		if c := evt.RepoCommit; c != nil && c.Repo == a.did {
			sent = c.Blocks
			for _, op := range c.Ops {
				if implied(op.Path) {
					first = append(first, deleteOf(op.Path))
				}
			}
		}
		return nil
	}), "read the commit's event")
	if sent == nil { // an inactive account sends none
		for path, r := range k.a.recs {
			if now := a.recs[path]; (now == nil || now.cid != r.cid || len(ws) == 1 && ws[0].path() == path) && implied(path) {
				first = append(first, deleteOf(path))
			}
		}
		if len(first) > 1 {
			// Their order isn't known here, and it can decide whether a node that
			// ends up as it was is stored again, with the new rev.
			return
		}
	} else if path := ws[0].path(); len(ws) == 1 && implied(path) && !slices.ContainsFunc(first, func(rw resolvedWrite) bool { return rw.path() == path }) {
		// It deleted the record at its own key and made the same one again. The
		// commit has no op for that, but its nodes count as written.
		if len(first) > 0 {
			return // in which order isn't known here
		}
		first = append(first, deleteOf(path))
		counts["same-like-again"]++
	}
	ws = append(first, ws...)

	got := w.blockRows(a.did)
	root, err := cbor.ParseCIDBytes([]byte(a.root))
	w.must(err, "parse root")
	car, want := w.wholeCommit(&k.a, k.before, ws, a.rev, []byte(got[root].data))
	if sent != nil && !bytes.Equal(sent, car) {
		w.failf("%s: the #commit has %d bytes of blocks, want %d, or others", a.did, len(sent), len(car))
	}
	for c, b := range want {
		if g, ok := got[c]; !ok {
			w.failf("%s: block %s was deleted or not stored: %.60x, rev %s at %s, before: %v", a.did, c, b.data, b.rev, a.rev, k.before[c].rev)
		} else if g != b {
			w.failf("%s: block %s has rev %s and %d bytes, want %s and %d", a.did, c, g.rev, len(g.data), b.rev, len(b.data))
		}
	}
	if a.leftovers {
		w.findGarbage(&k.a, k.before)
	}
	for c := range got {
		// A block that a repair left without a link may stay when it has been a
		// part of the repo again: a write can't tell that it had no other link.
		if _, ok := want[c]; !ok && !(a.leftovers && w.garbage[a.did][c]) {
			w.failf("%s: block %s should have been deleted", a.did, c)
		}
	}

	// What makes the commit an interesting one.
	uses := map[repomodel.CID]int{}
	for _, r := range a.recs {
		uses[r.cid]++
	}
	for path, r := range k.a.recs {
		if now := a.recs[path]; (now == nil || now.cid != r.cid) && uses[r.cid] > 0 {
			counts["repeat-kept"]++
		}
	}
	for _, rw := range ws {
		if rw.Action == "delete" {
			continue
		}
		now := a.recs[rw.path()]
		switch dropped := now == nil || now.cid != rw.rec.cid; {
		case dropped && uses[rw.rec.cid] > 0:
			counts["dropped-in-batch-kept"]++
		case dropped:
			counts["dropped-in-batch"]++
		case uses[rw.rec.cid] > 1:
			counts["repeat-written"]++
		}
	}
}

// findGarbage notes which of the account's blocks its repo doesn't link.
func (w *world) findGarbage(a *mAccount, blocks map[cbor.CID]storedBlock) {
	store := mst.NewMemBlockStore()
	for c, b := range blocks {
		w.must(store.PutBlock(c, []byte(b.data)), "copy a block")
	}
	root, err := cbor.ParseCIDBytes([]byte(a.root))
	w.must(err, "parse root")
	commit, err := repocore.ReadCommit(store, root)
	w.must(err, "read the commit")
	linked := map[cbor.CID]bool{root: true}
	w.must(repocore.WalkNodes(store, commit.Data, func(c cbor.CID) { linked[c] = true }, func(_ string, c cbor.CID) { linked[c] = true }), "walk the tree")
	if w.garbage == nil {
		w.garbage = map[string]map[cbor.CID]bool{}
	}
	if w.garbage[a.did] == nil {
		w.garbage[a.did] = map[cbor.CID]bool{}
	}
	for c := range blocks {
		if !linked[c] {
			w.garbage[a.did][c] = true
		}
	}
}

func deleteOf(path string) resolvedWrite {
	coll, rkey, _ := strings.Cut(path, "/")
	return resolvedWrite{mWrite: mWrite{Action: "delete"}, coll: coll, rkey: rkey}
}

// uncheck makes the account's next write read the whole tree.
func (w *world) uncheck(a *mAccount) {
	w.must(w.mdb.gdb.Exec("UPDATE repos SET checked_rev = '' WHERE did = ?", a.did).Error, "clear checked_rev")
}

// checkRepos does what the server does in the background after a start.
func (w *world) checkRepos(counts map[string]int) {
	at := func(a *mAccount) (checked bool) {
		w.must(w.mdb.gdb.Raw("SELECT checked_rev = rev FROM repos WHERE did = ?", a.did).Scan(&checked).Error, "load checked_rev")
		return checked
	}
	before := map[*mAccount]bool{}
	for _, a := range w.accts {
		before[a] = at(a)
	}
	w.must(w.s.checkRepos(context.Background()), "check the repos")
	for _, a := range w.accts {
		if checked := at(a); checked == a.broken {
			w.failf("%s: after a check of all repos checked is %t for a tree with broken=%t", a.did, checked, a.broken)
		} else if checked && !before[a] {
			counts["checked-again"]++
		}
		w.checkAccount(a)
	}
}

// olderKind is what an "older-write" does.
func (op mOp) olderKind() string { return []string{"create", "put", "delete", "batch"}[op.A%4] }

// olderWrite is a write by a version of cocoon from before repos.checked_rev,
// repos.written_rev and repeated_records, and what this one's next start does
// about it. It does the same to all other tables.
func (w *world) olderWrite(a *mAccount, op mOp, counts map[string]int) {
	w.unpack() // or no older version may run
	var repo models.Repo
	w.must(w.mdb.gdb.First(&repo, "did = ?", a.did).Error, "load the account")
	var rows []models.RepeatedRecord
	w.must(w.mdb.gdb.Find(&rows, "did = ?", a.did).Error, "load repeated_records")
	wasAt := a.rev
	op.Kind = op.olderKind()
	w.write(context.Background(), a, op, counts)
	if a.rev == wasAt {
		return
	}
	w.must(w.mdb.gdb.Exec("UPDATE repos SET checked_rev = ?, written_rev = ? WHERE did = ?", repo.CheckedRev, repo.WrittenRev, a.did).Error, "put checked_rev and written_rev back")
	w.must(w.mdb.gdb.Exec("DELETE FROM repeated_records WHERE did = ?", a.did).Error, "put repeated_records back")
	if len(rows) > 0 {
		w.must(w.mdb.gdb.Create(&rows).Error, "put repeated_records back")
	}
	w.must(w.s.migrateSinceFloor(context.Background()), "migrate since_floor")
	w.must(w.s.migratePublicBlobIndexes(context.Background()), "migrate public blob indexes")
	counts["older-write"]++
}
