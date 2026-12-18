package sqliteread

// #include "sqliteread.h"
import "C"

import (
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
// another connection commits.
//
// Where the disk can't read a page the query runs again without the mapping, and returns
// what a query without one returns. For a minute from then on nobody uses it.
type Mapping struct {
	m        *C.cocoon_mapping
	file     *os.File
	reported atomic.Uint64
	failed   func()
}

// Map maps the database file f for as long as the process runs. f must stay open, and
// SQLite must have opened the file for writing before f was: only then is it surely the
// same one in a container's image. Map fails where there is no room, and where the file
// system can't do it. failed is called, if it isn't nil, when pages couldn't be read, by
// the query that noticed.
func Map(f *os.File, failed func()) (*Mapping, error) {
	m := &Mapping{file: f, failed: failed}
	if errno := C.cocoon_map(C.int(f.Fd()), &m.m); errno != 0 {
		return nil, fmt.Errorf("mapping %s: %w", f.Name(), syscall.Errno(errno))
	}
	return m, nil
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
	if was := c.m.reported.Load(); was < n && c.m.reported.CompareAndSwap(was, n) && c.m.failed != nil {
		c.m.failed()
	}
	return true
}
