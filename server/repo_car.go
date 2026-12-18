package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/recentblocks"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/internal/sqliteread"
)

// errNoRepoBlocks is a repo that turned out to have no blocks, or no head.
var errNoRepoBlocks = errors.New("no blocks were read for the repo")

// repoCARQuery is the one statement that reads a repo for its CAR. If recent isn't
// set, did is known to have no row in recent_blocks. Looking there anyway made the
// shortest answers with since 12% dearer.
//
// The head and the blocks come from one statement, so from one snapshot. A
// write commits its new head and deletes the blocks the old head no longer
// shares in one transaction, so a head read in a statement of its own could be
// paired with blocks from after it was replaced: a CAR missing its own commit.
//
// On SQLite the first row is the head and its commit, or the row of recent_blocks
// that has the commit and other blocks. In that case the second row lists the revs
// of the blocks newer than the oldest of those, so that these can be put in between.
// The rest are blocks, the commit among them if it is in no such row. SQLite runs the
// arms of a UNION ALL in order. Neither has rows once the account is deleted, though its blocks go later (see
// account_delete.go): the first of those would be taken for the head.
// Postgres doesn't promise to, so there every row carries the head. It is an
// uncorrelated scalar subquery, evaluated once, but on SQLite copying it into
// every row made reading a large repo 14% slower. A join from repos to blocks
// reads one snapshot too, but sorts every block: on Postgres always, and on
// SQLite once ANALYZE has seen a repos table of one row.
//
// Blocks come newest first, as from the reference, straight off
// idx_blocks_by_rev. A reader that follows the tree as it arrives needs the
// commit and the upper nodes first, and those are new after every write. Among
// the blocks of one rev the reference goes by CID, which would cost a sort and
// tell a reader nothing. (On SQLite the commit is the first of them all.)
//
// recent_blocks has rows only on SQLite.
func repoCARQuery(sqlite, recent bool, did, since string) (query string, args []any) {
	newer, sinceArg := "", []any{}
	if since != "" {
		newer, sinceArg = " AND rev > ?", []any{since}
	}
	if !sqlite {
		return "SELECT (SELECT root FROM repos WHERE did = ?) AS root, cid, value FROM blocks WHERE did = ?" + newer + " ORDER BY rev DESC",
			append([]any{did, did}, sinceArg...)
	}
	commit := "(SELECT value FROM blocks WHERE did = repos.did AND cid = repos.root)"
	blocks := " UNION ALL SELECT * FROM (SELECT cid, value FROM blocks WHERE did = (SELECT did FROM repos WHERE did = ?)" + newer + " ORDER BY rev DESC)"
	if !recent {
		return "SELECT root, " + commit + " FROM repos WHERE did = ?" + blocks, append([]any{did, did}, sinceArg...)
	}
	row := "FROM recent_blocks WHERE did = repos.did AND root = repos.root"
	revs := fmt.Sprintf(" UNION ALL SELECT NULL, (SELECT group_concat(rev) FROM (SELECT rev FROM blocks WHERE did = repos.did%s"+
		" AND rev > (SELECT CAST(substr(data, %d, %d) AS TEXT) %s) ORDER BY rev DESC)) FROM repos WHERE did = ?", newer, recentblocks.OldestRev, recentblocks.RevSize, row)
	return "SELECT root, COALESCE((SELECT data " + row + "), " + commit + ") FROM repos WHERE did = ?" + revs + blocks,
		slices.Concat([]any{did}, sinceArg, []any{did, did}, sinceArg)
}

// writeRepoCAR writes did's repo to w as a CAR: a header naming the head
// commit, then the stored blocks, or those with a rev after since. If there
// are none it writes nothing and returns errNoRepoBlocks.
//
// It reads rows directly rather than through gorm structs: for a large repo,
// decoding hundreds of thousands of rows into models.Block dominated
// getRepo's time.
//
// If an account has a row of recent blocks, that is looked at first, by itself: it mostly
// has all there is since the rev. If it hasn't, everything is read anew, from one snapshot.
// An account without a row gets none later, as this version writes none.
func (s *Server) writeRepoCAR(ctx context.Context, w io.Writer, did, since string) error {
	sqlite := s.db.Client().Dialector.Name() == "sqlite"
	recent := sqlite && !s.noRecentBlocks.Load()
	if recent {
		var done bool
		var err error
		if recent, done, err = s.writeRecentCAR(ctx, w, did, since); err != nil || done {
			return err
		}
	}
	step := func(next func() bool) bool { return next() }
	if sqlite {
		ahead := newExportAhead(ctx, s, did, since)
		defer ahead.stop()
		step = ahead.step
	}
	query, args := repoCARQuery(sqlite, recent, did, since)
	rows, err := s.db.Raw(ctx, query, nil, args...).Rows()
	if err != nil {
		return fmt.Errorf("reading repo: %w", err)
	}
	defer rows.Close()

	var root, cid, value sql.RawBytes
	dest := []any{&root, &cid, &value}
	if sqlite {
		dest = []any{&cid, &value}
	}
	next := rows.Next
	out := carOrder{w: w, since: since}
	for step(next) {
		if err := rows.Scan(dest...); err != nil {
			return fmt.Errorf("reading repo: %w", err)
		}
		var err error
		switch {
		case !sqlite:
			if out.head == nil {
				err = out.begin(root)
			}
			if err == nil {
				err = out.block(cid, value)
			}
		case out.head == nil:
			err = out.first(cid, value)
		case cid == nil:
			out.revs = strings.FieldsFunc(string(value), func(c rune) bool { return c == ',' })
		default:
			err = out.block(cid, value)
		}
		if err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("reading repo: %w", err)
	}
	return out.end()
}

var recentCARQuery = sqliteread.NewQuery("SELECT root, data FROM recent_blocks WHERE did = ? AND " + recentblocks.Current)

// writeRecentCAR does what writeRepoCAR does if did's row of recent blocks has all blocks
// with a rev after since. found tells whether there is a row, done whether it did it.
func (s *Server) writeRecentCAR(ctx context.Context, w io.Writer, did, since string) (found, done bool, err error) {
	rows, err := s.db.ReadAll(ctx, recentCARQuery, did)
	if err != nil {
		return false, false, fmt.Errorf("reading repo: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		return false, false, nil
	}
	root, data := rows.Bytes(), rows.Bytes()
	blocks, err := recentblocks.Since(root, data, since)
	if err != nil || len(blocks) == 0 {
		return true, false, err
	}
	out := carOrder{w: w}
	if err := out.begin(root); err != nil {
		return true, false, err
	}
	for _, b := range blocks {
		if err := carutil.WriteBlock(w, b.CID, b.Data); err != nil {
			return true, false, err
		}
	}
	return true, true, nil
}

// carOrder writes a repo's CAR. It puts the blocks of the row in recent_blocks, if there
// is one, among those from blocks.
type carOrder struct {
	w     io.Writer
	since string

	head     []byte
	sentHead bool
	recent   []recentblocks.Entry // of the row, still to send, the newest last
	sent     map[string]bool      // each block that the row has
	revs     []string             // of the next ones from blocks, as far as recent has older ones
}

// begin writes the header.
func (o *carOrder) begin(root []byte) error {
	if len(root) == 0 {
		return errNoRepoBlocks
	}
	c, err := repoRootCID(root)
	if err != nil {
		return fmt.Errorf("parsing the repo's root: %w", err)
	}
	header, err := carutil.Header(c)
	if err != nil {
		return err
	}
	o.head = bytes.Clone(root)
	_, err = o.w.Write(header)
	return err
}

// first takes the first row on SQLite. value is the commit's block or a row of
// recent_blocks.
func (o *carOrder) first(root, value []byte) error {
	commit := value
	if recentblocks.IsRow(value) {
		row, err := recentblocks.Decode(root, bytes.Clone(value))
		if err != nil {
			return err
		}
		entries := row.Entries
		o.sent = make(map[string]bool, len(entries))
		for _, e := range entries {
			o.sent[string(e.CID.Bytes())] = false
			if e.Rev > o.since {
				o.recent = append(o.recent, e)
			}
		}
		o.sent[string(root)] = true
		commit = entries[len(entries)-1].Data
	}
	if _, err := repocore.DecodeCommit(commit); err != nil {
		return fmt.Errorf("the repo's head is not a commit among its blocks: %w", err)
	}
	if err := o.begin(root); err != nil {
		return err
	}
	o.sentHead = true
	return carutil.WriteBlock(o.w, root, commit)
}

// block takes a row of blocks.
func (o *carOrder) block(cid, value []byte) error {
	if len(o.recent) > 0 {
		rev := ""
		if len(o.revs) > 0 {
			rev, o.revs = o.revs[0], o.revs[1:]
		}
		if err := o.sendRecent(rev); err != nil {
			return err
		}
	}
	if bytes.Equal(cid, o.head) {
		if o.sentHead {
			return nil
		}
		o.sentHead = true
	} else if sent, ok := o.sent[string(cid)]; ok {
		// The same bytes can be a record and a tree node, so in both places.
		if sent {
			return nil
		}
		o.sent[string(cid)] = true
	}
	return carutil.WriteBlock(o.w, cid, value)
}

// sendRecent sends what the row has from rev on.
func (o *carOrder) sendRecent(rev string) error {
	for n := len(o.recent) - 1; n >= 0 && o.recent[n].Rev >= rev; n-- {
		e := o.recent[n]
		o.recent = o.recent[:n]
		raw := e.CID.Bytes()
		if o.sent[string(raw)] {
			continue
		}
		o.sent[string(raw)] = true
		if err := carutil.WriteBlock(o.w, raw, e.Data); err != nil {
			return err
		}
	}
	return nil
}

func (o *carOrder) end() error {
	if o.head == nil {
		return errNoRepoBlocks
	}
	if err := o.sendRecent(""); err != nil {
		return err
	}
	if !o.sentHead {
		return errors.New("the repo's head is not among its blocks")
	}
	return nil
}

// migrateSinceFloor marks the repos whose last commit was stored by a version
// that gave blocks the time they were written instead of their commit's rev. If
// a repo's revs ran ahead of the clock, as they can after an import, such a
// block looks older than a rev that lacks it, and getRepo with since would leave
// it out without a word. So since is honoured from that last commit on, and any
// earlier rev gets the whole repo.
//
// migrateOlderWrites calls it at each start for the accounts that an older version
// may have written to, a few hundred at a time: those after one DID and up to
// another. That is before anything is written, as a commit of this version hides
// the traces.
func (s *Server) migrateSinceFloor(ctx context.Context, after, upTo string) error {
	return s.db.Exec(ctx, sinceFloorQuery, nil, after, upTo).Error
}

const sinceFloorQuery = `UPDATE repos SET since_floor = rev WHERE ` + writtenByOlder + ` AND did > ? AND did <= ? AND COALESCE(since_floor, '') <> rev
	AND EXISTS (SELECT 1 FROM blocks WHERE blocks.did = repos.did AND blocks.cid = repos.root AND blocks.rev <> repos.rev)`
