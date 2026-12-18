package server

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/labstack/echo/v4"
)

const readAheadChunkSize = 256 << 10

type readAheadChunk = [readAheadChunkSize]byte

var readAheadChunks = sync.Pool{New: func() any { return new(readAheadChunk) }}

// readAheads is what all responses together have read ahead of their clients.
// That has limits, as the requests need no login. Each response keeps a little
// in memory, and the rest goes to a temporary file, or to memory as well if there
// is no room for files. When there is no room at all, the response is cut off
// that would take the longest to finish: slow clients can't keep the others out.
// The zero value is ready for use.
type readAheads struct {
	memory atomic.Int64

	mu    sync.Mutex // taken before that of a readAhead
	files int64
	large map[*readAhead]int64 // those beyond their little, and what each has of files

	// For tests; the zero values mean the constants and createTemp.
	memoryEach, memoryUsual, memoryMax, filesMax int64
	create                                       func() (*os.File, error)
}

const (
	readAheadMemoryEach  = 4 << 20
	readAheadMemoryUsual = 64 << 20  // while there is room for files
	readAheadMemoryMax   = 256 << 20 // at any time
	// readAheadFilesMax is the most that all files may hold. Half of the space
	// that would be free without them has to stay free, too.
	readAheadFilesMax = 4 << 30
	// readAheadPiece is how much is read from a file at a time.
	readAheadPiece = 64 << 10
)

// errCutOff is for a response that had to make room for others.
var errCutOff = xrpc.NewError(http.StatusServiceUnavailable, "NotEnoughResources", "Too many slow downloads at the moment, try again later")

// readAhead sends a response while it is being read from the database, by a
// goroutine of its own, and keeps what the client hasn't taken yet. The read has
// to end as soon as it can, not when a slow client is done: an open read keeps
// SQLite from reusing its WAL, which grows with every write until then.
type readAhead struct {
	room   *readAheads
	cancel context.CancelFunc
	done   chan struct{}
	began  time.Time

	// Only the goroutine uses these until done is closed.
	size    int64  // of what was written
	filling []byte // the chunk being written
	isLarge bool   // it is in room.large
	noFile  bool   // the file can't take more

	buf []byte // for pieces from the file; only the handler uses it

	mu      sync.Mutex
	more    *sync.Cond // queue or err changed
	queue   []piece
	sending []byte // the chunk that the handler is sending
	memory  int64  // what the queue and sending have of room.memory
	file    *os.File
	end     int64 // how far the file is written
	unread  int64 // how much of it is in the queue
	writing bool  // more is being written
	err     error // io.EOF once all of it was read
	waiting int64 // bytes in the queue
	taken   int64 // bytes that the client took
}

// piece is a part of a body: a chunk in memory, or n bytes of the file.
type piece struct {
	chunk []byte
	at, n int64
}

// start begins read, which is to write the response's body. The caller has to
// stop it.
func (r *readAheads) start(ctx context.Context, read func(ctx context.Context, w io.Writer) error) *readAhead {
	ctx, cancel := context.WithCancel(ctx)
	sp := &readAhead{room: r, cancel: cancel, done: make(chan struct{}), began: time.Now()}
	sp.more = sync.NewCond(&sp.mu)
	go func() {
		defer close(sp.done)
		// Outside the handler's goroutine a panic would end the process.
		defer func() {
			if p := recover(); p != nil {
				closeFile(sp.finish(fmt.Errorf("panic: %v", p)))
			}
		}()
		err := read(ctx, sp)
		if err == nil {
			err = sp.push()
		}
		if err == nil {
			err = io.EOF
		}
		closeFile(sp.finish(err))
	}()
	return sp
}

// Write adds to the body. It never waits for the client.
func (sp *readAhead) Write(p []byte) (int, error) {
	n := len(p)
	sp.size += int64(n)
	for len(p) > 0 {
		if len(sp.filling) == cap(sp.filling) {
			if err := sp.push(); err != nil {
				return n - len(p), err
			}
			if sp.filling == nil {
				sp.filling = readAheadChunks.Get().(*readAheadChunk)[:0]
			}
		}
		k := copy(sp.filling[len(sp.filling):cap(sp.filling)], p)
		sp.filling = sp.filling[:len(sp.filling)+k]
		p = p[k:]
	}
	return n, nil
}

// push passes on the chunk that was being filled.
func (sp *readAhead) push() error {
	if len(sp.filling) == 0 {
		return nil
	}
	r := sp.room
	if len(sp.filling) < readAheadChunkSize/2 && r.memory.Load() > r.usual()/2 {
		// The last one, and for most repos the only one: it needn't take up a
		// whole chunk. With more room, a copy isn't worth its time.
		data := bytes.Clone(sp.filling)
		readAheadChunks.Put((*readAheadChunk)(sp.filling[:readAheadChunkSize]))
		sp.filling = data
	}
	n := int64(cap(sp.filling))
	sp.mu.Lock()
	if sp.err != nil {
		defer sp.mu.Unlock()
		return sp.err
	}
	if sp.memory+n <= cmp.Or(r.memoryEach, readAheadMemoryEach) && r.takeMemory(n, r.usual()) {
		sp.keep()
		sp.mu.Unlock()
		return nil
	}
	sp.mu.Unlock()
	return sp.pushLarge()
}

// keep queues the chunk that was being filled, for which there is room in memory.
// mu is held.
func (sp *readAhead) keep() {
	sp.memory += int64(cap(sp.filling))
	sp.waiting += int64(len(sp.filling))
	sp.queue = append(sp.queue, piece{chunk: sp.filling})
	sp.filling = nil
	sp.more.Signal()
}

// pushLarge is push for a response that has its little in memory already.
func (sp *readAhead) pushLarge() error {
	r := sp.room
	if !sp.isLarge {
		sp.isLarge = true
		create := createTemp
		if r.create != nil {
			create = r.create
		}
		f, err := create()
		sp.noFile = err != nil
		sp.mu.Lock()
		sp.file = f
		sp.mu.Unlock()
	}
	inFile, err := r.makeRoom(sp)
	if err != nil {
		return err
	}
	if inFile {
		if err := sp.writeFile(); err == nil || sp.failed() != nil {
			return sp.failed()
		}
		// The disk is full, say. What is in the file can still be read.
		sp.noFile = true
		r.giveFile(sp, int64(len(sp.filling)))
		r.memory.Add(int64(cap(sp.filling)))
	}
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if sp.err != nil {
		r.giveMemory(int64(cap(sp.filling)))
		return sp.err
	}
	sp.keep()
	return nil
}

// writeFile moves the chunk that was being filled to the file.
func (sp *readAhead) writeFile() error {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if sp.err != nil {
		return sp.err
	}
	file, at, n := sp.file, sp.end, int64(len(sp.filling))
	sp.writing = true
	sp.mu.Unlock()
	_, err := file.WriteAt(sp.filling, at)
	sp.mu.Lock()
	sp.writing = false
	if sp.err != nil {
		return sp.err // it was cut off, and the file closed
	}
	if err != nil {
		return err
	}
	sp.end += n
	sp.unread += n
	sp.waiting += n
	if last := len(sp.queue) - 1; last >= 0 && sp.queue[last].chunk == nil {
		sp.queue[last].n += n
	} else {
		sp.queue = append(sp.queue, piece{at: at, n: n})
	}
	sp.filling = sp.filling[:0]
	sp.more.Signal()
	return nil
}

// createTemp fails if the temporary directory is in memory itself.
func createTemp() (*os.File, error) {
	f, err := os.CreateTemp("", "cocoon-download-*")
	if err != nil {
		return nil, err
	}
	// Where the system allows it the file goes now, so a crash leaves none.
	_ = os.Remove(f.Name())
	if _, inMemory, _ := fileSpace(f); inMemory {
		closeFile(f)
		return nil, fmt.Errorf("%s is in memory", os.TempDir())
	}
	return f, nil
}

func closeFile(f *os.File) {
	if f != nil {
		_ = f.Close()
		_ = os.Remove(f.Name()) // where it couldn't go before
	}
}

func (r *readAheads) usual() int64 { return cmp.Or(r.memoryUsual, readAheadMemoryUsual) }

// takeMemory tells whether there is room for n bytes more in memory, up to the
// limit. If so, they have to be given back.
func (r *readAheads) takeMemory(n, limit int64) bool {
	if r.memory.Add(n) > limit {
		r.memory.Add(-n)
		return false
	}
	return true
}

func (r *readAheads) giveMemory(n int64) { r.memory.Add(-n) }

// makeRoom finds room for the chunk that sp has filled, in its file or in memory.
// It may cut others off for that, or sp. A response that is the only large one
// gets more than the limits, or a very large repo could never be had.
func (r *readAheads) makeRoom(sp *readAhead) (inFile bool, err error) {
	var cut []*os.File
	defer func() { // without the lock: a large one takes a while
		for _, f := range cut {
			closeFile(f)
		}
	}()
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := sp.failed(); err != nil {
		return false, err // it was cut off, and must not be counted again
	}
	if r.large == nil {
		r.large = make(map[*readAhead]int64)
	}
	r.large[sp] += 0
	n := int64(len(sp.filling))
	for {
		alone := len(r.large) == 1
		inMemory := int64(cap(sp.filling))
		switch {
		case !sp.noFile && r.files+n <= r.filesLimit(sp):
			inFile = true
		case r.takeMemory(inMemory, cmp.Or(r.memoryMax, readAheadMemoryMax)):
			return false, nil
		case alone && sp.noFile:
			r.memory.Add(inMemory)
			return false, nil
		case alone:
			inFile = true
		}
		if inFile {
			r.large[sp] += n
			r.files += n
			return true, nil
		}
		slowest, longest := sp, sp.timeLeft(n)
		for other := range r.large {
			if left := other.timeLeft(0); other != sp && left > longest {
				slowest, longest = other, left
			}
		}
		r.forget(slowest)
		cut = append(cut, slowest.finish(errCutOff))
		if slowest == sp {
			return false, errCutOff
		}
	}
}

// filesLimit is how much all files may hold, as seen from sp's. mu is held.
func (r *readAheads) filesLimit(sp *readAhead) int64 {
	limit := cmp.Or(r.filesMax, readAheadFilesMax)
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if free, _, ok := fileSpace(sp.file); ok {
		limit = min(limit, (r.files+free)/2)
	}
	return limit
}

// giveFile gives back n bytes of sp's file, if it wasn't cut off.
func (r *readAheads) giveFile(sp *readAhead, n int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if had := r.large[sp]; had > 0 {
		n = min(n, had)
		r.large[sp] = had - n
		r.files -= n
	}
}

// forget gives back all of sp's file. mu is held.
func (r *readAheads) forget(sp *readAhead) {
	r.files -= r.large[sp]
	delete(r.large, sp)
}

// timeLeft is how long the client will take for what waits for it and n bytes
// more, if it goes on as fast as so far. At first it has the benefit of the
// doubt, as if it had taken a megabyte in a second.
func (sp *readAhead) timeLeft(n int64) time.Duration {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	passed := max(time.Second, time.Since(sp.began))
	return time.Duration(float64(sp.waiting+n) / float64(sp.taken+1<<20) * float64(passed))
}

func (sp *readAhead) failed() error {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	return sp.err
}

// finish sets how the body ends, unless it has failed before. A failure gives up
// what the client hasn't taken. The caller closes the file.
func (sp *readAhead) finish(err error) *os.File {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if sp.err == nil || sp.err == io.EOF {
		sp.err = err
	}
	sp.more.Signal()
	if err == io.EOF {
		return nil
	}
	sp.cancel()
	return sp.drop()
}

// drop gives up what is in memory and in the file. mu is held. The caller closes
// the file.
func (sp *readAhead) drop() *os.File {
	sp.room.giveMemory(sp.memory)
	sp.memory, sp.waiting, sp.unread = 0, 0, 0
	sp.queue, sp.sending = nil, nil
	f := sp.file
	sp.file = nil
	return f
}

// stop ends the read, waits until the database is done with it, and gives up
// what the client didn't take.
func (sp *readAhead) stop() {
	sp.cancel()
	<-sp.done
	sp.mu.Lock()
	f := sp.drop()
	sp.mu.Unlock()
	closeFile(f)
	if sp.isLarge {
		sp.room.mu.Lock()
		sp.room.forget(sp)
		sp.room.mu.Unlock()
	}
}

// wait waits for the first of the body, so that a read that fails before it
// can still be answered with an error.
func (sp *readAhead) wait() error {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	return sp.waitLocked()
}

// waitForAll waits until the read is done. The body has size bytes then.
func (sp *readAhead) waitForAll() error {
	<-sp.done
	if err := sp.failed(); err != io.EOF {
		return err
	}
	return nil
}

func (sp *readAhead) waitLocked() error {
	for len(sp.queue) == 0 && sp.err == nil {
		sp.more.Wait()
	}
	if sp.err != io.EOF {
		return sp.err
	}
	return nil
}

// next waits for the next piece of the body, which is valid until it is called
// again: that means that the client has taken the one before. After the last it
// returns io.EOF. A failed read is reported at once, even if some pieces are
// left.
func (sp *readAhead) next() ([]byte, error) {
	var free int64 // of the file
	defer func() {
		if free > 0 {
			sp.room.giveFile(sp, free)
		}
	}()
	sp.mu.Lock()
	defer sp.mu.Unlock()
	sp.sent()
	if err := sp.waitLocked(); err != nil {
		return nil, err
	}
	if len(sp.queue) == 0 {
		return nil, io.EOF
	}
	first := &sp.queue[0]
	if first.chunk != nil {
		sp.sending = first.chunk
		sp.waiting -= int64(len(sp.sending))
		sp.unqueue()
		return sp.sending, nil
	}

	if sp.buf == nil {
		sp.buf = make([]byte, readAheadPiece)
	}
	file, at, n := sp.file, first.at, min(first.n, readAheadPiece)
	sp.mu.Unlock()
	_, err := file.ReadAt(sp.buf[:n], at)
	sp.mu.Lock()
	if sp.err != nil && sp.err != io.EOF {
		return nil, sp.err // it was cut off, and the file closed
	}
	if err != nil {
		return nil, fmt.Errorf("reading a temporary file: %w", err)
	}
	first = &sp.queue[0] // the queue may have moved
	first.at += n
	first.n -= n
	if first.n == 0 {
		sp.unqueue()
	}
	sp.waiting -= n
	sp.unread -= n
	sp.taken += n
	if sp.unread == 0 && !sp.writing && sp.err == nil {
		// The client has caught up with the file.
		if err := file.Truncate(0); err == nil {
			free, sp.end = sp.end, 0
		}
	}
	return sp.buf[:n], nil
}

// unqueue removes the first piece. mu is held.
func (sp *readAhead) unqueue() {
	sp.queue[0] = piece{}
	sp.queue = sp.queue[1:]
}

// sent gives back what the last chunk took. mu is held.
func (sp *readAhead) sent() {
	chunk := sp.sending
	if chunk == nil {
		return
	}
	sp.sending = nil
	sp.taken += int64(len(chunk))
	n := int64(cap(chunk))
	sp.memory -= n
	sp.room.giveMemory(n)
	if n == readAheadChunkSize {
		readAheadChunks.Put((*readAheadChunk)(chunk[:readAheadChunkSize]))
	}
}

// writeReadAheadError answers instead of a body of which nothing was sent yet.
func writeReadAheadError(e echo.Context, err error) error {
	if errors.Is(err, errCutOff) {
		e.Response().Header().Set("Retry-After", "60")
	}
	return xrpc.Write(e, err)
}

// sendReadAhead answers with what is read into sp. The caller has waited for the
// first of it.
func (s *Server) sendReadAhead(e echo.Context, contentType string, sp *readAhead) error {
	res := e.Response()
	res.Header().Set(echo.HeaderContentType, contentType)
	res.WriteHeader(http.StatusOK)
	for {
		piece, err := sp.next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			s.abortResponse(e, err)
		}
		if _, err := res.Write(piece); err != nil {
			return nil // the client went away
		}
	}
}

// abortResponse breaks the connection after a failure in the middle of a
// response. One that just ended there could pass for a whole one.
func (s *Server) abortResponse(e echo.Context, err error) {
	// The panic skips the request log, so this is the only trace.
	if e.Request().Context().Err() == nil {
		s.logger.Error("reading failed after part of the response was sent", "path", e.Request().URL.Path, "error", err)
	}
	panic(http.ErrAbortHandler)
}
