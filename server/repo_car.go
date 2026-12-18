package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"slices"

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
// On SQLite the first row is the head and its commit, or the row of recent_blocks that
// has the commit and other blocks. The rest are blocks, the commit among them if it is in
// no such row. SQLite runs the arms of a UNION ALL in order. Neither has rows once the
// account is deleted, though its blocks go later (see account_delete.go): the first of
// those would be taken for the head. If recent is set, each block comes with its rev, so
// that those of the row can be put in between.
// Postgres doesn't promise to keep the order, so there every row carries the head. It is an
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
	rev := "NULL"
	if recent {
		rev = "rev"
		commit = "COALESCE((SELECT data FROM recent_blocks WHERE did = repos.did AND root = repos.root), " + commit + ")"
	}
	return "SELECT root, " + commit + ", NULL FROM repos WHERE did = ?" +
			" UNION ALL SELECT * FROM (SELECT cid, value, " + rev + " FROM blocks WHERE did = (SELECT did FROM repos WHERE did = ?)" + newer + " ORDER BY rev DESC)",
		append([]any{did, did}, sinceArg...)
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
	rows, err := s.repoCARRows(ctx, sqlite, recent, did, since)
	if err != nil {
		return fmt.Errorf("reading repo: %w", err)
	}
	defer rows.close()
	step := func(read func(most int) int) bool { return read(1) > 0 }
	if sqlite {
		ahead := newExportAhead(ctx, s, did, since)
		defer ahead.stop()
		step = ahead.step
	}
	out := carOrder{w: w, since: since}
	for step(rows.read) {
		if err := rows.each(func(a, b, c []byte) error {
			switch {
			case sqlite && out.head == nil:
				return out.first(a, b)
			case sqlite:
				return out.block(a, b, c)
			case out.head == nil:
				if err := out.begin(a); err != nil {
					return err
				}
			}
			return out.block(b, c, nil)
		}); err != nil {
			return err
		}
	}
	if err := rows.err; err != nil {
		return fmt.Errorf("reading repo: %w", err)
	}
	return out.end()
}

// repoCARStreams are repoCARQuery's statements for SQLite.
var repoCARStreams = func() map[carForm]*sqliteread.Query {
	qs := map[carForm]*sqliteread.Query{}
	for _, since := range []string{"", "a rev"} {
		for _, recent := range []bool{false, true} {
			query, _ := repoCARQuery(true, recent, "", since)
			qs[carForm{recent, since != ""}] = sqliteread.NewQuery(query)
		}
	}
	return qs
}()

type carForm struct{ recent, since bool }

// carRows are the rows of repoCARQuery, read in pieces.
type carRows struct {
	stream *sqliteread.Stream
	piece  *sqliteread.Rows

	// Without a stream, as on PostgreSQL, a piece is one row from the driver.
	rows *sql.Rows
	cols [3]sql.RawBytes

	err error
}

func (s *Server) repoCARRows(ctx context.Context, sqlite, recent bool, did, since string) (*carRows, error) {
	query, args := repoCARQuery(sqlite, recent, did, since)
	r := &carRows{}
	if sqlite {
		var err error
		if r.stream, err = s.db.ReadStream(ctx, repoCARStreams[carForm{recent, since != ""}], args...); err != nil || r.stream != nil {
			return r, err
		}
	}
	rows, err := s.db.Raw(ctx, query, nil, args...).Rows()
	if err != nil {
		return nil, err
	}
	r.rows = rows
	return r, nil
}

// read reads the next piece, of up to most rows, and returns how many it has: none at the
// end or if there is an err.
func (r *carRows) read(most int) int {
	if r.stream != nil {
		r.piece = r.stream.Next(most)
		r.err = r.stream.Err()
		return r.piece.Len()
	}
	if !r.rows.Next() {
		r.err = r.rows.Err()
		return 0
	}
	if r.err = r.rows.Scan(&r.cols[0], &r.cols[1], &r.cols[2]); r.err != nil {
		return 0
	}
	return 1
}

// each calls row with the columns of each row of the piece. They are valid until the next
// read.
func (r *carRows) each(row func(a, b, c []byte) error) error {
	if r.stream == nil {
		return row(r.cols[0], r.cols[1], r.cols[2])
	}
	for r.piece.Next() {
		if err := row(r.piece.Bytes(), r.piece.Bytes(), r.piece.Bytes()); err != nil {
			return err
		}
	}
	return nil
}

func (r *carRows) close() {
	if r.stream != nil {
		r.stream.Close()
	} else {
		_ = r.rows.Close()
	}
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
	recent   []recentblocks.Raw // of the row, still to send, the newest last
	sent     map[rowCID]bool    // each block that the row has
}

type rowCID [recentblocks.CIDSize]byte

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
		var err error
		if o.recent, err = recentblocks.Blocks(root, bytes.Clone(value)); err != nil {
			return err
		}
		o.sent = make(map[rowCID]bool, len(o.recent))
		for _, b := range o.recent {
			o.sent[rowCID(b.CID)] = false
		}
		o.sent[rowCID(root)] = true
		commit = o.recent[len(o.recent)-1].Data
		o.recent = slices.DeleteFunc(o.recent, func(b recentblocks.Raw) bool { return string(b.Rev) <= o.since })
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

// block takes a row of blocks. The rev is needed only if there is a row of recent_blocks.
func (o *carOrder) block(cid, value, rev []byte) error {
	if len(o.recent) > 0 {
		if err := o.sendRecent(rev); err != nil {
			return err
		}
	}
	if bytes.Equal(cid, o.head) {
		if o.sentHead {
			return nil
		}
		o.sentHead = true
	} else if len(o.sent) > 0 && len(cid) == len(rowCID{}) {
		// The same bytes can be a record and a tree node, so in both places.
		if sent, ok := o.sent[rowCID(cid)]; sent {
			return nil
		} else if ok {
			o.sent[rowCID(cid)] = true
		}
	}
	return carutil.WriteBlock(o.w, cid, value)
}

// sendRecent sends what the row has from rev on.
func (o *carOrder) sendRecent(rev []byte) error {
	for n := len(o.recent) - 1; n >= 0 && string(o.recent[n].Rev) >= string(rev); n-- {
		b := o.recent[n]
		o.recent = o.recent[:n]
		if o.sent[rowCID(b.CID)] {
			continue
		}
		o.sent[rowCID(b.CID)] = true
		if err := carutil.WriteBlock(o.w, b.CID, b.Data); err != nil {
			return err
		}
	}
	return nil
}

func (o *carOrder) end() error {
	if o.head == nil {
		return errNoRepoBlocks
	}
	if err := o.sendRecent(nil); err != nil {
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
