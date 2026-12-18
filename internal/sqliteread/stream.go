package sqliteread

/*
#include "sqliteread.h"
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"unsafe"

	"github.com/mattn/go-sqlite3"
)

// streamBuffer is how many bytes a Stream makes room for if it has less than a row needs,
// and the row isn't larger. It never has more than keepBuffer in memory, or one row.
const streamBuffer = 64 << 10

// Stream is an answer that is read in pieces. All of them are from one read transaction,
// which ends with the last piece or with Close. Until then the WAL can't start over, and
// the connection is taken: whoever reads must not wait for a client in between.
//
// One goroutine uses it.
type Stream struct {
	ctx    context.Context
	pool   *Pool
	conn   *conn // nil when the answer has ended
	st     *C.sqlite3_stmt
	atRow  bool // the row it stands at hasn't been read
	broken bool
	end    func() // the context's

	rows *Rows
	err  error
}

var errBusy = errors.New("as many streams run as may")

// Stream begins to run q. The caller has to close what it returns. An error that wraps
// ErrOpen means that q did not run. That is so too if no connection is free: waiting for
// one could take as long as the longest answer.
func (p *Pool) Stream(ctx context.Context, q *Query, args ...any) (*Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r := newRows()
	defer r.Close()
	var err error
	for _, a := range args {
		if r.buf, err = appendValue(r.buf, a); err != nil {
			return nil, err
		}
	}
	select {
	case p.sem <- struct{}{}:
	default:
		return nil, fmt.Errorf("%w: %w", ErrOpen, errBusy)
	}
	c, err := p.connect()
	if err != nil {
		return nil, err
	}
	st, err := c.prepare(q)
	if err == nil {
		err = c.setArgs(r.buf)
	}
	if err == nil {
		if rc := C.cocoon_read_begin(c.r, st, C.int64_t(len(r.buf))); rc != C.SQLITE_OK {
			err = c.error(rc)
		}
	}
	if err != nil {
		if c.failed() {
			err = ErrPage // whatever it says
		}
		p.put(c, false)
		c.m.tell()
		return nil, err
	}
	s := &Stream{ctx: ctx, pool: p, conn: c, st: st, end: func() {}, rows: newRows()}
	if ctx.Done() != nil {
		s.end = c.stopWith(ctx)
	}
	return s, nil
}

// Next returns the next rows, at least one and at most most, as many as fit in the
// buffer. They are valid until the next call and needn't be closed. It returns nil at the
// end, and after an error, which Err returns.
func (s *Stream) Next(most int) *Rows {
	if s.conn == nil {
		return nil
	}
	r := s.rows
	buf := r.buf[:cap(r.buf)]
	if len(buf) > keepBuffer { // for a large row
		buf = nil
	}
	var res C.cocoon_result
	for {
		if len(buf) == 0 {
			buf = make([]byte, max(streamBuffer, int(res.next)))
		}
		rc := C.cocoon_read_some(s.st, C.int(boolInt(s.atRow)), C.int64_t(most), (*C.uchar)(unsafe.Pointer(&buf[0])), C.int64_t(len(buf)), &res)
		s.atRow = rc == C.READ_FULL
		if s.atRow && res.rows == 0 {
			if res.next > MaxBytes {
				s.fail(ErrTooLarge)
				return nil
			}
			buf = nil
			continue
		}
		if s.conn.failed() { // also what these rows are from may be an empty page
			s.fail(ErrPage)
			return nil
		}
		*r = Rows{buf: buf[:res.len], n: int(res.rows)}
		if rc != C.READ_FULL && rc != C.READ_ENOUGH {
			var err error
			if rc != C.SQLITE_OK {
				// Whatever it was, a new connection doesn't have it in memory.
				if err = s.conn.error(rc); rc&0xff == C.int(sqlite3.ErrInterrupt) && s.ctx.Err() != nil {
					err = s.ctx.Err()
				} else {
					s.broken = true
				}
			}
			s.release(err)
			if err != nil {
				return nil
			}
		}
		if r.n == 0 {
			return nil
		}
		return r
	}
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Err returns why Next returned nil before the end of the answer, if it did.
func (s *Stream) Err() error { return s.err }

func (s *Stream) fail(err error) {
	C.cocoon_read_end(s.st)
	s.release(err)
}

// release gives the connection back. Nothing runs on it any more.
func (s *Stream) release(err error) {
	s.end()
	s.pool.put(s.conn, s.broken)
	s.conn.m.tell()
	s.conn, s.err = nil, err
}

// Close ends the answer. The rows of the last Next aren't valid any more.
func (s *Stream) Close() {
	if s.conn != nil {
		C.cocoon_read_end(s.st)
		s.release(nil)
	}
	if s.rows != nil {
		s.rows.Close()
		s.rows = nil
	}
}
