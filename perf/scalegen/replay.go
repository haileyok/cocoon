package main

import (
	"fmt"
	"math/rand/v2"
	"slices"

	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/recording_blockstore"
	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/crypto"
	"github.com/jcalabro/atmos/mst"
)

// change is what a commit does to one record.
type change struct {
	rec    *record // for a delete only its collection and rkey are set
	del    bool
	update bool
	prev   cbor.CID // of an update or delete
}

// commit is one commit, with the rows that it adds and removes.
type commit struct {
	t        int64
	rev      string
	cid      cbor.CID
	data     cbor.CID
	changes  []change
	blocks   []recording_blockstore.Block // tree nodes and then the commit, without records
	removed  []cbor.CID
	uploads  []blob // uploaded just before it
	imported bool   // it replaces the repo
	// For the event logs, which only go back so far:
	car      []byte
	since    string
	prevData cbor.CID
}

// sink gets an account's history in order. The commits are only valid during
// the call.
type sink interface {
	created(a *account, genesis *commit) error
	commit(a *account, c *commit) error
}

// outcome is an account's state at the end.
type outcome struct {
	root    cbor.CID
	rev     string
	records int
	commits int
	sample  [][3]string
	blobs   []string
}

type blockMap map[cbor.CID][]byte

func (m blockMap) GetBlock(c cbor.CID) ([]byte, error) {
	if b, ok := m[c]; ok {
		return b, nil
	}
	return nil, fmt.Errorf("%w: %s", mst.ErrBlockNotFound, c.String())
}

func (m blockMap) PutBlock(c cbor.CID, b []byte) error { m[c] = b; return nil }

type replay struct {
	m      *model
	a      *account
	key    *crypto.K256PrivateKey
	store  blockMap
	tree   *mst.Tree
	refs   repocore.LeafRefs
	root   cbor.CID
	data   cbor.CID
	rev    string
	last   int64
	avatar *blob
	out    outcome
}

// replayAccount lives through the account's history, one commit for each write
// as the servers make them, so that each store gets the rows that it would have
// got, in their order, and loses those that it would have lost.
func (m *model) replayAccount(a *account, to sink) (*outcome, error) {
	r := &replay{m: m, a: a, key: m.signingKey(a), store: blockMap{}, refs: repocore.LeafRefs{}}
	r.tree = mst.NewTree(r.store)
	if a.avatar {
		b := m.blob(a, 0)
		r.avatar = &b
		r.out.blobs = append(r.out.blobs, b.cid.String())
	}
	c, err := r.commit(a.createdAt(), nil, false)
	if err != nil {
		return nil, err
	}
	if err := to.created(a, c); err != nil {
		return nil, err
	}
	type deletion struct {
		t int64
		j int
		k kind
	}
	var deletions []deletion
	taken := map[uint64]struct{}{}
	write := func(j int) *record {
		k := m.kind(a, j)
		switch k {
		case kindProfile:
			return m.profile(a, j, r.avatar)
		case kindPost:
			return m.post(a, j)
		}
		return m.link(a, j, k, taken)
	}
	for j := range a.n {
		if t := m.deletedAt(a, j, m.kind(a, j)); t > 0 {
			deletions = append(deletions, deletion{t, j, m.kind(a, j)})
		}
	}
	slices.SortFunc(deletions, func(x, y deletion) int { return int(min(max(x.t-y.t, -1), 1)) })

	if a.imported > 0 {
		gone := map[int]bool{}
		for len(deletions) > 0 && deletions[0].t <= a.importedAt {
			gone[deletions[0].j] = true
			deletions = deletions[1:]
		}
		var profile *record
		var changes []change
		for j := range a.imported {
			rec := write(j)
			if rec.kind == kindProfile {
				profile = rec
			} else if !gone[j] {
				changes = append(changes, change{rec: rec})
			}
		}
		if profile != nil {
			changes = append(changes, change{rec: profile})
		}
		// Importers go through the tree from left to right.
		slices.SortFunc(changes, func(x, y change) int {
			if x.rec.collection != y.rec.collection {
				return cmpString(x.rec.collection, y.rec.collection)
			}
			return cmpString(x.rec.rkey, y.rec.rkey)
		})
		if err := r.write(to, a.importedAt, changes, true); err != nil {
			return nil, err
		}
	}
	remove := func() error {
		d := deletions[0]
		deletions = deletions[1:]
		rec := &record{kind: d.k, collection: collections[d.k], rkey: m.rkey(a, d.j)}
		return r.write(to, d.t, []change{{rec: rec, del: true}}, false)
	}
	for j := a.imported; j < a.n; j++ {
		for len(deletions) > 0 && deletions[0].t <= m.at(a, j) {
			if err := remove(); err != nil {
				return nil, err
			}
		}
		if err := r.write(to, m.at(a, j), []change{{rec: write(j)}}, false); err != nil {
			return nil, err
		}
	}
	for len(deletions) > 0 {
		if err := remove(); err != nil {
			return nil, err
		}
	}
	r.out.root, r.out.rev = r.root, r.rev
	return &r.out, r.sample()
}

func cmpString(a, b string) int {
	if a < b {
		return -1
	}
	return 1
}

func (r *replay) write(to sink, t int64, changes []change, imported bool) error {
	c, err := r.commit(t, changes, imported)
	if err != nil {
		return fmt.Errorf("%s: %w", r.a.did, err)
	}
	for _, ch := range changes {
		if ch.del || ch.update {
			continue
		}
		for _, b := range ch.rec.blobs {
			c.uploads = append(c.uploads, b)
			if b.n > 0 && len(r.out.blobs) < 10 {
				r.out.blobs = append(r.out.blobs, b.cid.String())
			}
		}
	}
	return to.commit(r.a, c)
}

func (r *replay) commit(t int64, changes []change, imported bool) (*commit, error) {
	t = max(t, r.last+1)
	r.last = t
	c := &commit{t: t, rev: atmos.NewTID(t, 0).String(), since: r.rev, prevData: r.data, changes: changes, imported: imported}
	bs := recording_blockstore.New(r.store)
	records := map[cbor.CID]bool{}
	ops := make([]*repocore.Op, 0, len(changes))
	for i := range changes {
		ch := &changes[i]
		path := ch.rec.collection + "/" + ch.rec.rkey
		var value *cbor.CID
		if !ch.del {
			if err := bs.PutBlock(ch.rec.cid, ch.rec.value); err != nil {
				return nil, err
			}
			records[ch.rec.cid] = true
			value = &ch.rec.cid
		}
		op, err := repocore.ApplyOp(r.tree, path, value)
		if err != nil {
			return nil, err
		}
		if op.Prev != nil {
			ch.prev, ch.update = *op.Prev, !ch.del
		} else if ch.del {
			return nil, fmt.Errorf("nothing to delete at %s", path)
		}
		ops = append(ops, op)
	}
	root, data, err := repocore.CommitTree(bs, r.tree, r.a.did, c.rev, r.key)
	if err != nil {
		return nil, err
	}
	r.refs.Apply(ops)
	if r.root.Defined() {
		diff, err := repocore.DiffTrees(bs, r.data, data, bs.Wrote)
		if err != nil {
			return nil, err
		}
		if c.removed, err = repocore.Superseded(bs, diff, r.refs, r.root, root, ops); err != nil {
			return nil, err
		}
	}
	for _, b := range bs.GetWriteLog() {
		if !records[b.CID] {
			c.blocks = append(c.blocks, b)
		}
	}
	if t >= r.m.eventsFrom() {
		if c.car, err = repocore.CommitCAR(bs, root, data, ops, c.removed); err != nil {
			return nil, err
		}
	}
	for _, old := range c.removed {
		delete(r.store, old)
	}
	c.cid, c.data = root, data
	r.root, r.data, r.rev = root, data, c.rev
	r.out.commits++
	return c, nil
}

// sample picks records for the load generator to read.
func (r *replay) sample() error {
	rnd := rand.New(rand.NewPCG(mix(r.m.Seed, uint64(r.a.idx)), saltSample))
	return r.tree.Walk(func(key string, v cbor.CID) error {
		r.out.records++
		at := len(r.out.sample)
		if at < 5 {
			r.out.sample = append(r.out.sample, [3]string{})
		} else if at = rnd.IntN(r.out.records); at >= 5 {
			return nil
		}
		i := slices.Index([]byte(key), '/')
		r.out.sample[at] = [3]string{key[:i], key[i+1:], v.String()}
		return nil
	})
}
