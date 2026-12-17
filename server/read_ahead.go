package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"

	"github.com/labstack/echo/v4"
)

const readAheadChunkSize = 256 << 10

type readAheadChunk = [readAheadChunkSize]byte

var readAheadChunks = sync.Pool{New: func() any { return new(readAheadChunk) }}

// readAhead sends a response while it is being read from the database, by a
// goroutine of its own, and keeps what the client hasn't taken yet, however
// much that is. The read has to end as soon as it can, not when a slow client
// is done: an open read keeps SQLite from reusing its WAL, which grows with
// every write until then. (spool is for a response that must be complete before
// any of it is sent.)
type readAhead struct {
	cancel context.CancelFunc
	done   chan struct{}

	mu     sync.Mutex
	more   *sync.Cond // chunks or err changed
	chunks [][]byte   // oldest first
	err    error      // io.EOF once all of it was read

	filling []byte // the chunk being written, used only by the goroutine
}

// newReadAhead starts read, which is to write the response's body. The caller has
// to stop it.
func newReadAhead(ctx context.Context, read func(ctx context.Context, w io.Writer) error) *readAhead {
	ctx, cancel := context.WithCancel(ctx)
	sp := &readAhead{cancel: cancel, done: make(chan struct{})}
	sp.more = sync.NewCond(&sp.mu)
	go func() {
		defer close(sp.done)
		// Outside the handler's goroutine a panic would end the process.
		defer func() {
			if p := recover(); p != nil {
				sp.finish(fmt.Errorf("panic: %v", p))
			}
		}()
		sp.finish(read(ctx, sp))
	}()
	return sp
}

// Write adds to the body. It never waits for the client.
func (sp *readAhead) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		if len(sp.filling) == cap(sp.filling) {
			sp.push()
			sp.filling = readAheadChunks.Get().(*readAheadChunk)[:0]
		}
		k := copy(sp.filling[len(sp.filling):cap(sp.filling)], p)
		sp.filling = sp.filling[:len(sp.filling)+k]
		p = p[k:]
	}
	return n, nil
}

func (sp *readAhead) push() {
	if len(sp.filling) == 0 {
		return
	}
	sp.mu.Lock()
	sp.chunks = append(sp.chunks, sp.filling)
	sp.mu.Unlock()
	sp.more.Signal()
	sp.filling = nil
}

func (sp *readAhead) finish(err error) {
	if err == nil {
		sp.push()
		err = io.EOF
	}
	sp.mu.Lock()
	sp.err = err
	sp.mu.Unlock()
	sp.more.Signal()
}

// wait waits for the first of the body, so that a read that fails before it
// can still be answered with an error.
func (sp *readAhead) wait() error {
	sp.mu.Lock()
	defer sp.mu.Unlock()
	for len(sp.chunks) == 0 && sp.err == nil {
		sp.more.Wait()
	}
	if sp.err != io.EOF {
		return sp.err
	}
	return nil
}

// next waits for the next piece of the body. After the last it returns io.EOF.
// A failed read is reported at once, even if some pieces are left.
func (sp *readAhead) next() ([]byte, error) {
	if err := sp.wait(); err != nil {
		return nil, err
	}
	sp.mu.Lock()
	defer sp.mu.Unlock()
	if len(sp.chunks) == 0 {
		return nil, io.EOF
	}
	chunk := sp.chunks[0]
	sp.chunks[0] = nil
	sp.chunks = sp.chunks[1:]
	return chunk, nil
}

// stop ends the read and waits until the database is done with it.
func (sp *readAhead) stop() {
	sp.cancel()
	<-sp.done
}

// sendReadAhead answers with what is read into sp. The caller has waited for the
// first of it.
func (s *Server) sendReadAhead(e echo.Context, contentType string, sp *readAhead) error {
	res := e.Response()
	res.Header().Set(echo.HeaderContentType, contentType)
	res.WriteHeader(http.StatusOK)
	for {
		chunk, err := sp.next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			s.abortResponse(e, err)
		}
		if _, err := res.Write(chunk); err != nil {
			return nil // the client went away
		}
		readAheadChunks.Put((*readAheadChunk)(chunk[:readAheadChunkSize]))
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
