package server

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos/cbor"
)

// repoChange is a commit that is ready to be stored. Storing it doesn't change it,
// so a transaction that failed can be run again.
type repoChange struct {
	did              string
	oldRoot, newRoot cbor.CID
	rev              string
	blocks           []carutil.Block // what the commit wrote, each once
	removed          []cbor.CID      // to delete once blocks are stored
	records          []models.Record // written; without a Cid: deleted
	events           []*firehose.Event
	created          []bool // for each of records, whether the tree had none at its key
	repeats          repeatedRecords
}

// size is how many bytes of data it stores.
func (c *repoChange) size() (n int) {
	for _, b := range c.blocks {
		n += len(b.Data)
	}
	for _, r := range c.records {
		n += len(r.Value)
	}
	return n
}

// repeatedRecords is what a commit does to the account's rows in
// repeated_records: see models.RepeatedRecord. A count that is too low would
// delete a block that is still needed; one that is too high only leaves a block
// behind.
type repeatedRecords struct {
	// whole means that the whole tree was read: counts are all of the account's
	// rows. Otherwise they are those that change, with 0 for one to delete.
	whole  bool
	counts map[cbor.CID]int32
	// fresh are the records that the commit links and the write found no other
	// link to, with the number of keys it gives them. If such a block is stored
	// already, it has another link. None of them is also a node or the commit of
	// the same write, whose link would be missing here: a record that a write
	// puts has a $type, and those have none. See prepareRecord and
	// prepareRecordMap.
	fresh map[cbor.CID]int32
	// known are the blocks among those written whose links don't change or are in
	// counts. Any other that is stored already is a record that is now a tree
	// node or the commit too. Only an import can bring such a record.
	known map[cbor.CID]bool
}

// renewBlockSQL gives a block that was stored before the rev of the commit that
// wrote it again.
const renewBlockSQL = "UPDATE blocks SET rev = ?, value = ? WHERE did = ? AND cid = ? AND rev IS DISTINCT FROM ?"

// moveHeadSQL makes a commit the account's current one, if the head still is the commit
// that it builds on. It takes the rev three times.
const moveHeadSQL = "UPDATE repos SET root = ?, rev = ?, checked_rev = ?, written_rev = ? WHERE did = ? AND root = ?"

// errHeadMoved means that another process has changed the repo since this one read it:
// the write locks are in the memory of each. At an update the old server can still answer
// requests while the new one starts. Whoever returns it has changed nothing, or fails its
// transaction.
var errHeadMoved = errors.New("another process has changed the repository meanwhile")

// execFunc runs a statement in the caller's transaction and returns how many rows
// it changed.
type execFunc func(query string, args ...any) (int64, error)

// The most rows that one statement inserts.
const maxInsertRows = 200

func insertRows(exec execFunc, into, row, conflict string, n int, args func(i int) []any) (changed int64, err error) {
	for from := 0; from < n; from += maxInsertRows {
		to := min(from+maxInsertRows, n)
		var all []any
		for i := from; i < to; i++ {
			all = append(all, args(i)...)
		}
		c, err := exec("INSERT INTO "+into+" VALUES "+row+strings.Repeat(", "+row, to-from-1)+" "+conflict, all...)
		if err != nil {
			return 0, err
		}
		changed += c
	}
	return changed, nil
}

// moveHead comes before all else that the commit stores, for two reasons. If the head has
// moved, nothing has to be undone, so a group of commits goes on without this one. And
// PostgreSQL has whoever else moves it wait until this transaction ends.
func (c *repoChange) moveHead(exec execFunc) error {
	n, err := exec(moveHeadSQL, c.newRoot.Bytes(), c.rev, c.rev, c.rev, c.did, c.oldRoot.Bytes())
	if err == nil && n != 1 {
		err = errHeadMoved
	}
	return err
}

// storeBlocks stores the commit's blocks and what it does to repeated_records.
func (c *repoChange) storeBlocks(exec execFunc) error {
	insert := func(conflict string) (int64, error) {
		return insertRows(exec, "blocks (did, cid, rev, value)", "(?, ?, ?, ?)", "ON CONFLICT (did, cid) "+conflict, len(c.blocks), func(i int) []any {
			return []any{c.did, c.blocks[i].CID.Bytes(), c.rev, c.blocks[i].Data}
		})
	}
	r := &c.repeats
	if r.whole {
		if _, err := insert("DO UPDATE SET rev = excluded.rev, value = excluded.value"); err != nil {
			return err
		}
		// Rows from before an import, or before an older version wrote.
		if _, err := exec("DELETE FROM repeated_records WHERE did = ?", c.did); err != nil {
			return err
		}
		return c.setCounts(exec, r.counts)
	}

	inserted, err := insert("DO NOTHING")
	if err != nil {
		return err
	}
	if err := c.setCounts(exec, r.counts); err != nil {
		return err
	}
	stored := map[cbor.CID]bool{} // before this commit
	var order []carutil.Block
	if inserted < int64(len(c.blocks)) {
		order = c.likelyStored()
	}
	for _, b := range order {
		if int64(len(c.blocks)-len(stored)) == inserted {
			break // the others are new
		}
		n, err := exec(renewBlockSQL, c.rev, b.Data, c.did, b.CID.Bytes(), c.rev)
		if err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		stored[b.CID] = true
	}
	if int64(len(c.blocks)-len(stored)) != inserted {
		return fmt.Errorf("%d of a commit's %d blocks are new and %d were stored already", inserted, len(c.blocks), len(stored))
	}
	for _, b := range c.blocks {
		links := r.fresh[b.CID]
		if links == 0 && !r.known[b.CID] {
			links = 1
		}
		switch {
		case stored[b.CID] && links > 0:
			// It has another link. (Or none, if an older version left it behind. Then
			// it stays behind.)
			_, err = exec("INSERT INTO repeated_records (did, cid, links) VALUES (?, ?, ?) ON CONFLICT (did, cid) DO UPDATE SET links = repeated_records.links + ?",
				c.did, b.CID.Bytes(), int64(links)+1, int64(links))
		case links > 1:
			err = c.setCounts(exec, map[cbor.CID]int32{b.CID: links})
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// likelyStored returns the commit's blocks, those first that may be stored
// already: nodes that came out as they were, then records with the content of
// another one.
func (c *repoChange) likelyStored() []carutil.Block {
	place := func(b carutil.Block) int {
		switch {
		case c.repeats.known[b.CID]:
			return 0
		case c.repeats.fresh[b.CID] > 0:
			return 1
		}
		return 2
	}
	return slices.SortedStableFunc(slices.Values(c.blocks), func(a, b carutil.Block) int { return place(a) - place(b) })
}

// setCounts writes counts to repeated_records. A count of 0 deletes the row.
func (c *repoChange) setCounts(exec execFunc, counts map[cbor.CID]int32) error {
	var set []cbor.CID
	for cid, n := range counts {
		if n > 0 {
			set = append(set, cid)
		} else if _, err := exec("DELETE FROM repeated_records WHERE did = ? AND cid = ?", c.did, cid.Bytes()); err != nil {
			return err
		}
	}
	slices.SortFunc(set, func(a, b cbor.CID) int { return strings.Compare(a.String(), b.String()) })
	_, err := insertRows(exec, "repeated_records (did, cid, links)", "(?, ?, ?)", "ON CONFLICT (did, cid) DO UPDATE SET links = excluded.links", len(set), func(i int) []any {
		return []any{c.did, set[i].Bytes(), int64(counts[set[i]])}
	})
	return err
}

// errCountsWrong means that repeated_records or the stored tree isn't what the
// other says.
var errCountsWrong = errors.New("repeated_records has fewer links to a record than the tree")

// The most blocks that one statement deletes. A power of two.
const maxBlockDeletes = 256

// deleteBlocks deletes the blocks that the commit superseded, after storeBlocks.
// oneByOne is for PostgreSQL: it may look up a list of CIDs by did alone, in the
// index on (did, rev), and go through all blocks of the account. It did so for
// four CIDs of an account that had grown since the last ANALYZE.
func (c *repoChange) deleteBlocks(exec execFunc, oneByOne bool) error {
	perStatement := maxBlockDeletes
	if oneByOne {
		perStatement = 1
	}
	var deleted int64
	for chunk := range slices.Chunk(c.removed, perStatement) {
		// Repeat the last CID up to a power of two. Each length is a statement of
		// its own, and a connection keeps only so many prepared.
		args := []any{c.did}
		for _, cid := range chunk {
			args = append(args, cid.Bytes())
		}
		for n := len(args) - 1; n&(n-1) != 0; n++ {
			args = append(args, args[len(args)-1])
		}
		// A tree node that is still a record too has a row. The space after the
		// parenthesis is for gorm, which takes a []byte there for a list.
		n, err := exec("DELETE FROM blocks WHERE did = ? AND cid IN ( ?"+strings.Repeat(", ?", len(args)-2)+
			") AND NOT EXISTS (SELECT 1 FROM repeated_records r WHERE r.did = blocks.did AND r.cid = blocks.cid)", args...)
		if err != nil {
			return err
		}
		deleted += n
	}
	if deleted == int64(len(c.removed)) {
		return nil
	}
	for _, cid := range c.removed {
		n, err := exec("UPDATE repeated_records SET links = links - 1 WHERE did = ? AND cid = ?", c.did, cid.Bytes())
		if err == nil && n > 0 {
			_, err = exec("DELETE FROM repeated_records WHERE did = ? AND cid = ? AND links < 2", c.did, cid.Bytes())
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// countLinks returns how many links each record has that ops replace or that the
// batch wrote and dropped again, before ops. rows are the account's rows of
// repeated_records for what ops replace or delete, and stored tells whether a
// block is stored.
func countLinks(ops []*repocore.Op, written []cbor.CID, rows map[cbor.CID]int32, stored func([]cbor.CID) (map[cbor.CID]bool, error)) (repocore.LeafRefs, error) {
	refs := repocore.LeafRefs{}
	left := map[cbor.CID]int32{}
	linked := map[cbor.CID]bool{}
	for _, op := range ops {
		if op.Value != nil {
			linked[*op.Value] = true
		}
		if op.Prev == nil {
			continue
		}
		refs[*op.Prev] = max(rows[*op.Prev], 1)
		if left[*op.Prev]++; left[*op.Prev] > refs[*op.Prev] {
			return nil, errCountsWrong
		}
	}
	var dropped []cbor.CID
	for _, c := range written {
		if !linked[c] && refs[c] == 0 && !slices.Contains(dropped, c) {
			dropped = append(dropped, c)
		}
	}
	if len(dropped) > 0 {
		held, err := stored(dropped)
		if err != nil {
			return nil, err
		}
		for c := range held {
			refs[c] = 1 // or more
		}
	}
	return refs, nil
}
