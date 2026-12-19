package sqliteread

// #include "sqliteread.h"
import "C"

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
)

// Mapping is a database file in memory, for the connections of any number of pools. They
// see in it what a read of the file returns at that moment.
//
// Without one a connection copies each page with a system call, and keeps it only until
// another connection commits. A Mapping needs the whole file in the system's page cache.
// It is over when that no longer holds, or when the disk can't read a page of it: a query
// that got no page then runs again. From then on all is as without one, until Again.
type Mapping struct {
	m     *C.cocoon_mapping
	ended func(error)

	mu   sync.Mutex  // for changes of told
	told atomic.Bool // ended was called since the last Again
}

var (
	// ErrNotInMemory: parts of the file aren't in the system's page cache.
	ErrNotInMemory = errors.New("not all of the database file is in memory")
	// ErrPage: the disk couldn't read a page, or the file got shorter.
	ErrPage = errors.New("a page of the database file could not be read")
)

// Map maps the database file f for as long as the process runs. f must stay open, and
// SQLite must have opened the file for writing before f was: only then is it surely the
// same one in a container's image. Map fails with ErrNotInMemory, where there is no room,
// and where the file system can't do it or the system doesn't tell what is in memory. It
// takes about 20 ms of the CPU for each GB.
//
// ended is called, if it isn't nil, by the query that notices that the mapping is over,
// with one of the two errors: each time that it's over. It mustn't call Again.
func Map(f *os.File, ended func(error)) (*Mapping, error) {
	m := &Mapping{ended: ended}
	switch errno := C.cocoon_map(C.int(f.Fd()), &m.m); errno {
	case 0:
		return m, nil
	case C.COCOON_NOT_IN_MEMORY:
		return nil, ErrNotInMemory
	default:
		return nil, fmt.Errorf("mapping %s: %w", f.Name(), syscall.Errno(errno))
	}
}

// Again has connections read from m again after it ended with ErrNotInMemory, if the
// whole file is in memory now: those that are open too, whatever they are doing. It
// returns ErrNotInMemory if it isn't, and ErrPage for good if a page couldn't be read. It
// does nothing if m isn't over.
func (m *Mapping) Again() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch C.cocoon_map_again(m.m) {
	case 0:
		m.told.Store(false)
		return nil
	case C.COCOON_NOT_IN_MEMORY:
		return ErrNotInMemory
	default:
		return ErrPage
	}
}

func (m *Mapping) c() *C.cocoon_mapping {
	if m == nil {
		return nil
	}
	return m.m
}

// failed tells whether a page of m couldn't be read.
func (m *Mapping) failed() bool {
	return m != nil && atomic.LoadUint32((*uint32)(&m.m.failed)) != 0
}

// tell reports that m is over, once each time.
func (m *Mapping) tell() {
	over := func() bool { return atomic.LoadUint32((*uint32)(&m.m.over)) != 0 }
	if m == nil || !over() || m.told.Load() {
		return
	}
	m.mu.Lock()
	news := over() && !m.told.Load() // or it's back already
	m.told.Store(m.told.Load() || news)
	m.mu.Unlock()
	if !news || m.ended == nil {
		return
	}
	if m.failed() {
		m.ended(ErrPage)
	} else {
		m.ended(ErrNotInMemory)
	}
}

// failed tells whether c may have got an empty page instead of one that couldn't be read,
// be it for its own query or for another. What it has returned since it was opened is
// worth nothing then, and what it returns from now on. So every query has to ask after
// its last page and before anyone sees its rows. If it has to run again, a new connection
// can't fail in this way: it gets no page of the mapping.
func (c *conn) failed() bool {
	return c.m != nil && !c.late && c.m.failed()
}
