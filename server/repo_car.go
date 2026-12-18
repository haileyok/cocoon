package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/repocore"
)

// errNoRepoBlocks is a repo that turned out to have no blocks, or no head.
var errNoRepoBlocks = errors.New("no blocks were read for the repo")

// repoCARQuery is the one statement that reads a repo for its CAR. It takes
// the DID twice and then since, if that is used.
//
// The head and the blocks come from one statement, so from one snapshot. A
// write commits its new head and deletes the blocks the old head no longer
// shares in one transaction, so a head read in a statement of its own could be
// paired with blocks from after it was replaced: a CAR missing its own commit.
//
// On SQLite the first row is the head and its commit, and the rest are blocks,
// the commit among them. SQLite runs the arms of a UNION ALL in order. Neither
// has rows once the account is deleted, though its blocks go later (see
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
func repoCARQuery(sqlite, since bool) string {
	newer := ""
	if since {
		newer = " AND rev > ?"
	}
	if !sqlite {
		return "SELECT (SELECT root FROM repos WHERE did = ?) AS root, cid, value FROM blocks WHERE did = ?" + newer + " ORDER BY rev DESC"
	}
	return "SELECT root, (SELECT value FROM blocks WHERE did = repos.did AND cid = repos.root) FROM repos WHERE did = ?" +
		" UNION ALL SELECT * FROM (SELECT cid, value FROM blocks WHERE did = (SELECT did FROM repos WHERE did = ?)" + newer + " ORDER BY rev DESC)"
}

// writeRepoCAR writes did's repo to w as a CAR: a header naming the head
// commit, then the stored blocks, or those with a rev after since. If there
// are none it writes nothing and returns errNoRepoBlocks.
//
// It reads rows directly rather than through gorm structs: for a large repo,
// decoding hundreds of thousands of rows into models.Block dominated
// getRepo's time.
func (s *Server) writeRepoCAR(ctx context.Context, w io.Writer, did, since string) error {
	args := []any{did, did}
	if since != "" {
		args = append(args, since)
	}
	sqlite := s.db.Client().Dialector.Name() == "sqlite"
	step := func(next func() bool) bool { return next() }
	if sqlite {
		ahead := newExportAhead(ctx, s, did, since)
		defer ahead.stop()
		step = ahead.step
	}
	rows, err := s.db.Raw(ctx, repoCARQuery(sqlite, since != ""), nil, args...).Rows()
	if err != nil {
		return fmt.Errorf("reading repo: %w", err)
	}
	defer rows.Close()

	var head []byte
	var root, cid, value sql.RawBytes
	dest := []any{&root, &cid, &value}
	if sqlite {
		dest = []any{&cid, &value}
	}
	sentHead := false
	next := rows.Next
	for step(next) {
		if err := rows.Scan(dest...); err != nil {
			return fmt.Errorf("reading repo: %w", err)
		}
		isHead := false
		if head == nil {
			if sqlite {
				if _, err := repocore.DecodeCommit(value); err != nil {
					return fmt.Errorf("the repo's head is not a commit among its blocks: %w", err)
				}
				root = cid
			}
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
			if _, err := w.Write(header); err != nil {
				return err
			}
			head = bytes.Clone(root)
			isHead = bytes.Equal(cid, head)
		} else if isHead = bytes.Equal(cid, head); isHead && sentHead {
			continue
		}
		sentHead = sentHead || isHead
		if err := carutil.WriteBlock(w, cid, value); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("reading repo: %w", err)
	}
	if head == nil {
		return errNoRepoBlocks
	}
	if !sentHead {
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
