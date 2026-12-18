package db

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"time"
)

// SQLite asks for one page at a time, wherever it is in the file. A spinning disk
// needs about 12 ms for each that the system hasn't cached, so on a server that has
// just started, a write to a large account can take minutes, and the copy for a
// backup a quarter of an hour for each GB. The same GB in order takes such a disk ten
// seconds.
//
// Preload therefore has the system read db's whole file into its page cache, if that
// has room for it. What is cached already isn't read again. On a disk that answers at
// once it changes little, and takes a second.
//
// The WAL comes first. It is small, and each commit needs it: SQLite's frames don't end
// where pages do, so where it starts over the system has to read each page that isn't
// cached before it can write into it.
//
// pace is asked again and again how fast it should go; nil means One.
//
// It does nothing for a database in memory, and only Linux says how much room there
// is.
func Preload(ctx context.Context, db *sql.DB, pace func() Pace) (Preloaded, error) {
	var p Preloaded
	if !canPreload {
		return p, nil
	}
	f, err := openForever(ctx, db)
	if f == nil {
		return p, err
	}
	files := []*os.File{f}
	wal, err := os.Open(f.Name() + "-wal")
	if err == nil {
		defer wal.Close() // SQLite has no locks on this one
		files = []*os.File{wal, f}
	} else if !errors.Is(err, os.ErrNotExist) {
		return p, err
	}
	sizes := make([]int64, len(files))
	for i, f := range files {
		info, err := f.Stat()
		if err != nil {
			return p, err
		}
		sizes[i] = info.Size()
		p.Size += sizes[i]
	}
	if p.Room, err = availableMemory(); err != nil || p.Size > p.Room {
		return p, err
	}
	start := time.Now()
	for i, f := range files {
		r := inOrder{size: sizes[i], pace: pace, ask: askFor(f), read: readerOf(f)}
		err = r.run(ctx)
		p.Paused += r.paused
		if err != nil {
			break
		}
	}
	p.Took, p.Done = time.Since(start), err == nil
	return p, err
}

// MemoryRoom returns how many bytes this process and the page cache can still take
// without swapping, or an error where that can't be told.
func MemoryRoom() (int64, error) { return memoryRoom("/") }

// A variable for tests.
var availableMemory = MemoryRoom

// Preloaded is what Preload did. Without Done and an error, there was nothing to do
// or not enough room.
type Preloaded struct {
	Done bool
	Size int64 // of the file and the WAL
	Room int64 // for them, in bytes
	Took time.Duration
	// Paused is how much of that it left the disk to others.
	Paused time.Duration
}

// Pace is how much of the disk Preload takes. All other reads wait behind the ones
// that are under way.
type Pace int

const (
	One   Pace = iota // One read at a time, without a break.
	Rush              // Many at once. Requests that read much one by one would keep getting in between, and all of them are better off when this is done.
	Tenth             // A few at a time, and then nothing for nine times as long as they took.
)

const (
	// preloadStep is how much is asked for at a time. The system reads no more for one
	// request than its read-ahead or the largest transfer of the disk, and leaves out the
	// rest without saying so. 128 KB is Linux's usual read-ahead.
	preloadStep = 128 << 10

	rushAhead = 32 << 20
	// One at a time: others wait no longer than they do for one more client.
	calmAhead = preloadStep
	// More than one step, or the disk would spend most of a turn on finding the place.
	tenthAhead = 1 << 20
)

const tenthPause = 9 // times as long as the reads before it took

// inOrder reads a file from front to back.
type inOrder struct {
	size int64
	pace func() Pace
	ask  func(at, n int64)                     // has the system read n bytes from at on, and doesn't wait for it
	read func(p []byte, at int64) (int, error) // waits

	paused time.Duration
}

func (r *inOrder) run(ctx context.Context) error {
	buf := make([]byte, preloadStep)
	turn := time.Now() // when the reads of a Tenth began
	for asked, read := int64(0), int64(0); read < r.size; {
		if err := ctx.Err(); err != nil {
			return err
		}
		ahead := int64(calmAhead)
		if r.pace != nil {
			switch r.pace() {
			case Rush:
				ahead = rushAhead
			case Tenth:
				if ahead = 0; read >= asked {
					if err := r.pause(ctx, tenthPause*time.Since(turn)); err != nil {
						return err
					}
					turn, ahead = time.Now(), tenthAhead
				}
			}
		}
		for ; asked < r.size && asked < read+ahead; asked += preloadStep {
			r.ask(asked, preloadStep)
		}
		// Reading what was asked for waits for it. Where asking does nothing, this
		// does the work.
		n, err := r.read(buf, read)
		if errors.Is(err, io.EOF) || err == nil && n == 0 { // VACUUM made the file shorter
			return nil
		} else if err != nil {
			return err
		}
		read += int64(n)
	}
	return nil
}

func (r *inOrder) pause(ctx context.Context, d time.Duration) error {
	start := time.Now()
	defer func() { r.paused += time.Since(start) }()
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
