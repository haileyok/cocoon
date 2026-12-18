package sqliteread

// #include "sqliteread.h"
import "C"

import (
	"context"
	"fmt"
	"os"
	"sync/atomic"
	"syscall"

	"github.com/mattn/go-sqlite3"
)

// Mapping is a database file in memory, for the connections of any number of pools. They
// see in it what a read of the file returns at that moment.
//
// Without one a connection copies each page with a system call, and keeps it only until
// another connection commits. With one it does that the first two times that anyone needs
// the page, so that pages that are read once in a while never cost a fault from the disk.
// It starts over when the system has used the memory for something else.
//
// Where the disk can't read a page the query runs again without the mapping, and returns
// what a query without one returns. For a minute from then on nobody uses it.
type Mapping struct {
	m        *C.cocoon_mapping
	file     *os.File
	failed   func()
	reported atomic.Int64 // the failure that failed was last called for, as in when
}

// Map maps the database file f for as long as the process runs. f must stay open, and
// SQLite must have opened the file for writing before f was: only then is it surely the
// same one in a container's image. Map fails where there is no room, and where the file
// system can't do it.
//
// failed is called, if it isn't nil, by the query that notices that a page couldn't be
// read, but not twice within a minute.
func Map(f *os.File, failed func()) (*Mapping, error) {
	m := &Mapping{file: f, failed: failed}
	if errno := C.cocoon_map(C.int(f.Fd()), &m.m); errno != 0 {
		return nil, fmt.Errorf("mapping %s: %w", f.Name(), syscall.Errno(errno))
	}
	return m, nil
}

// Look has the pages that the system has cached now read from the mapping at once. It takes
// about 15 ms of the CPU for each GB of the file.
func (m *Mapping) Look(ctx context.Context) error {
	info, err := m.file.Stat()
	if err != nil {
		return err
	}
	if C.cocoon_map_honest(m.m) == 0 {
		return nil // the system won't tell this process
	}
	const piece = 64 << 20
	for off := int64(0); off < info.Size() && ctx.Err() == nil; off += piece {
		C.cocoon_map_look(m.m, C.int64_t(off), piece)
	}
	return ctx.Err()
}

func (m *Mapping) c() *C.cocoon_mapping {
	if m == nil {
		return nil
	}
	return m.m
}

// failures is how often a page of m couldn't be read.
func (m *Mapping) failures() uint64 {
	if m == nil {
		return 0
	}
	return atomic.LoadUint64((*uint64)(&m.m.failed))
}

// mappingTries is how often a query runs that reads from a mapping of which pages can't be
// read. From the second time on it reads without it, unless a minute has passed.
const mappingTries = 3

var errMapping error = &Error{Err: sqlite3.Error{Code: sqlite3.ErrIoErr}, Msg: "disk I/O error: can't read a page of the database"}

// failed tells whether c may have got an empty page instead of one that couldn't be read,
// be it for its own query or for another. What it has returned since it was opened is
// worth nothing then, and what it returns from now on. So every query has to ask after
// its last page and before anyone sees its rows.
func (c *conn) failed() bool {
	n := c.m.failures()
	if n == c.seen {
		return false
	}
	if m := c.m; m.failed != nil {
		was, when := m.reported.Load(), atomic.LoadInt64((*int64)(&m.m.when))
		if (was == 0 || when-was >= int64(m.m.rest)) && m.reported.CompareAndSwap(was, when) {
			m.failed()
		}
	}
	return true
}
