package server

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/space"
)

// spool holds the body of a request, in memory, or in a temporary file once it is
// longer than keep.
type spool struct {
	keep int
	mem  bytes.Buffer
	file *os.File
	w    *bufio.Writer // to file
	size int64
}

func (s *spool) Write(p []byte) (int, error) {
	if s.file == nil && s.mem.Len()+len(p) > s.keep {
		f, err := os.CreateTemp("", "cocoon-spool-*")
		if err != nil {
			return 0, fmt.Errorf("creating a temporary file: %w", err)
		}
		// Where the system allows it the file goes now, so a crash leaves none.
		_ = os.Remove(f.Name())
		s.file, s.w = f, bufio.NewWriterSize(f, 64<<10)
		if _, err := s.w.Write(s.mem.Bytes()); err != nil {
			return 0, err
		}
		s.mem = bytes.Buffer{}
	}
	s.size += int64(len(p))
	if s.file != nil {
		return s.w.Write(p)
	}
	return s.mem.Write(p)
}

// bytes returns all that was written.
func (s *spool) bytes() ([]byte, error) {
	if s.file == nil {
		return s.mem.Bytes(), nil
	}
	if err := s.w.Flush(); err != nil {
		return nil, err
	}
	b := make([]byte, s.size)
	_, err := s.file.ReadAt(b, 0)
	return b, err
}

func (s *spool) Close() {
	if s.file != nil {
		_ = s.file.Close()
		_ = os.Remove(s.file.Name())
		s.file = nil
	}
}

// exportRepoTries is how often exportSpaceRepo starts over. The last try holds
// off the account's writes.
const exportRepoTries = 3

// exportSpaceRepo reads the archive of a repo at its latest commit. The caller has
// to stop it. The commit is nil if there is no repo.
//
// It is complete before any of it is sent, as a write to the repo meanwhile would
// spoil it. What is in it is private, and may go to a temporary file. Where the
// system allows it, that has no name, so nobody else can open it.
func (s *Server) exportSpaceRepo(ctx context.Context, ref space.Ref, repo string) (*readAhead, *space.Commit, error) {
	for try := 1; try <= exportRepoTries; try++ {
		out, commit, err := func() (*readAhead, *space.Commit, error) {
			if try == exportRepoTries {
				defer s.lockRepoWrite(repo)()
			}
			return s.tryExportSpaceRepo(ctx, ref, repo)
		}()
		if !errors.Is(err, errRepoMoved) {
			return out, commit, err
		}
	}
	return nil, nil, errRepoMoved
}

// errRepoMoved reports a write to a repo while it was exported.
var errRepoMoved = errors.New("the space repo changed during its export")

func (s *Server) tryExportSpaceRepo(ctx context.Context, ref space.Ref, repo string) (*readAhead, *space.Commit, error) {
	st := s.spaceStore(s.db.Client().WithContext(ctx), repo)
	state, err := st.getRepoState(ref.String())
	if err != nil {
		return nil, nil, err
	}
	commit, err := buildCommit(ref, repo, state)
	if err != nil || commit == nil {
		return nil, nil, err
	}
	out := s.readAheads.start(ctx, func(ctx context.Context, w io.Writer) error {
		st := s.spaceStore(s.db.Client().WithContext(ctx), repo)
		if err := space.SerializeRepo(w, *commit, st.records(ref.String())); err != nil {
			return err
		}
		// Every write changes the rev with the records. If the rev is still the
		// commit's, the records read since are too.
		now, err := st.getRepoState(ref.String())
		if err == nil && (now == nil || now.Rev == nil || *now.Rev != commit.Rev) {
			err = errRepoMoved
		}
		return err
	})
	if err := out.waitForAll(); err != nil {
		out.stop()
		return nil, nil, err
	}
	return out, commit, nil
}

// records reads a repo's records in path order, one at a time. A record's bytes
// are good until the next.
func (st *spaceStore) records(uri string) func(yield func(space.SerializedRecord, error) bool) {
	return func(yield func(space.SerializedRecord, error) bool) {
		// Every uri in a repo has the same prefix, so this is path order too.
		rows, err := st.db.Model(&models.SpaceRecord{}).Select("collection", "rkey", "value").
			Where("did = ? AND space = ?", st.did, uri).Order(st.byBytes("uri") + " asc").Rows()
		if err != nil {
			yield(space.SerializedRecord{}, err)
			return
		}
		defer rows.Close()
		var value sql.RawBytes
		for rows.Next() {
			var rec space.SerializedRecord
			err := rows.Scan(&rec.Collection, &rec.Rkey, &value)
			rec.Bytes = value
			if !yield(rec, err) || err != nil {
				return
			}
		}
		if err := rows.Err(); err != nil {
			yield(space.SerializedRecord{}, err)
		}
	}
}
