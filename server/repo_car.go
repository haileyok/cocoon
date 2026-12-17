package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"sync"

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
// the commit among them. SQLite runs the arms of a UNION ALL in order.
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
		" UNION ALL SELECT * FROM (SELECT cid, value FROM blocks WHERE did = ?" + newer + " ORDER BY rev DESC)"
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
	for rows.Next() {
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

const carChunkSize = 256 << 10

type carChunk = [carChunkSize]byte

var carChunks = sync.Pool{New: func() any { return new(carChunk) }}

// carReader reads a repo's CAR from the database in a goroutine of its own and
// keeps what the client hasn't taken yet, however much that is. The read has
// to end as soon as it can, not when a slow client is done: an open read keeps
// SQLite from reusing its WAL, which grows with every write until then.
type carReader struct {
	cancel context.CancelFunc
	done   chan struct{}

	mu     sync.Mutex
	more   *sync.Cond // chunks or err changed
	chunks [][]byte   // oldest first
	err    error      // io.EOF once all of it was read

	filling []byte // the chunk being written, used only by the goroutine
}

func (s *Server) readRepoCAR(ctx context.Context, did, since string) *carReader {
	ctx, cancel := context.WithCancel(ctx)
	r := &carReader{cancel: cancel, done: make(chan struct{})}
	r.more = sync.NewCond(&r.mu)
	go func() {
		defer close(r.done)
		// Outside the handler's goroutine a panic would end the process.
		defer func() {
			if p := recover(); p != nil {
				r.finish(fmt.Errorf("reading a repo panicked: %v", p))
			}
		}()
		r.finish(s.writeRepoCAR(ctx, r, did, since))
	}()
	return r
}

// Write adds to the CAR. It never waits for the client.
func (r *carReader) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if len(r.filling) == cap(r.filling) {
			r.push()
			r.filling = carChunks.Get().(*carChunk)[:0]
		}
		k := copy(r.filling[len(r.filling):cap(r.filling)], p)
		r.filling = r.filling[:len(r.filling)+k]
		p = p[k:]
	}
	return n, nil
}

func (r *carReader) push() {
	if len(r.filling) == 0 {
		return
	}
	r.mu.Lock()
	r.chunks = append(r.chunks, r.filling)
	r.mu.Unlock()
	r.more.Signal()
	r.filling = nil
}

func (r *carReader) finish(err error) {
	if err == nil {
		r.push()
		err = io.EOF
	}
	r.mu.Lock()
	r.err = err
	r.mu.Unlock()
	r.more.Signal()
}

// next waits for the next piece of the CAR. After the last it returns io.EOF.
// A failed read is reported at once, even if some pieces are left.
func (r *carReader) next() ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for len(r.chunks) == 0 && r.err == nil {
		r.more.Wait()
	}
	if len(r.chunks) == 0 || (r.err != nil && r.err != io.EOF) {
		return nil, r.err
	}
	chunk := r.chunks[0]
	r.chunks[0] = nil
	r.chunks = r.chunks[1:]
	return chunk, nil
}

// free lets a piece's memory be used again.
func (r *carReader) free(chunk []byte) {
	carChunks.Put((*carChunk)(chunk[:carChunkSize]))
}

// stop ends the read and waits until the database is done with it.
func (r *carReader) stop() {
	r.cancel()
	<-r.done
}
