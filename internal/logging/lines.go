package logging

import (
	"io"
	"runtime"
	"sync"
)

// Lines writes the lines of a log to its writer, one after the other.
//
// At first whoever logs writes the line. After Buffer a goroutine does that, so that
// nobody else waits for a disk that is busy, or for a container's log driver that hangs.
// It writes a line as soon as it can, and everything that has come together until then at
// once. No line is dropped and none overtakes another: when maxWaiting bytes wait, those
// who log wait too.
type Lines struct {
	w io.Writer

	mu       sync.Mutex
	changed  sync.Cond // something was written
	buffered bool
	waiting  []byte // whole lines, for the goroutine
	spare    []byte // for them while it writes those before
	writing  bool   // it does
	awake    bool   // it will look at waiting before it sleeps
	wake     chan struct{}

	taken, written int64 // bytes by the goroutine's way since the start
}

const (
	// maxWaiting is how many bytes may wait to be written, with those that are under way. A
	// single line may be longer. It is also the most that a kill can cost.
	maxWaiting = 1 << 20
	// keepWaiting is how large a buffer may be to be used again.
	keepWaiting = 64 << 10
)

func newLines(w io.Writer) *Lines {
	l := &Lines{w: w}
	l.changed.L = &l.mu
	return l
}

// Buffer has a goroutine write the lines from now on. What it hasn't written when the
// process ends is lost, so call Unbuffer before.
func (l *Lines) Buffer() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buffered = true
	if l.wake == nil {
		l.wake = make(chan struct{}, 1)
		go l.run()
	}
}

// Unbuffer returns when all lines so far are written. Later ones are written by whoever
// logs them, also those of goroutines that still run then.
func (l *Lines) Unbuffer() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buffered = false
	l.drain()
}

// drain waits until nothing waits. The caller holds mu, and no line may come to waiting.
func (l *Lines) drain() {
	for l.writing || len(l.waiting) > 0 {
		l.changed.Wait()
	}
}

// Write writes one whole line. It doesn't keep it.
func (l *Lines) Write(line []byte) (int, error) {
	l.mu.Lock()
	for l.buffered && l.taken > l.written && l.taken-l.written+int64(len(line)) > maxWaiting {
		l.changed.Wait()
	}
	if !l.buffered {
		defer l.mu.Unlock()
		l.drain()
		return l.w.Write(line)
	}
	l.waiting = append(l.waiting, line...)
	l.taken += int64(len(line))
	sleeps := !l.awake
	l.awake = true
	l.mu.Unlock()
	if sleeps {
		l.wake <- struct{}{} // there is room: it only sleeps when it has taken the last one
	}
	return len(line), nil
}

// Wait returns when all lines from before the call are written.
func (l *Lines) Wait() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for end := l.taken; l.written < end; {
		l.changed.Wait()
	}
}

func (l *Lines) run() {
	for range l.wake {
		// On one core it would run right behind the first who logs, and write that one line.
		// The others that can run now go first. On an idle server there are none.
		runtime.Gosched()
		l.mu.Lock()
		for len(l.waiting) > 0 {
			lines := l.waiting
			l.waiting, l.spare, l.writing = l.spare[:0], nil, true
			l.mu.Unlock()
			_, _ = l.w.Write(lines) // nowhere to report it
			l.mu.Lock()
			l.written += int64(len(lines))
			l.writing = false
			if cap(lines) <= keepWaiting {
				l.spare = lines
			}
			l.changed.Broadcast()
		}
		l.awake = false
		l.mu.Unlock()
	}
}
