package server

import (
	"io"
	"os"
	"sync"
)

// uploadMemory is the most of an upload that stays in memory.
const uploadMemory = 4 * readAheadChunkSize

// uploadSpool holds an upload until all of it has arrived. In memory it takes
// what that needs, a chunk at a time, and only as long as there is room among
// the read aheads. A larger one goes to a temporary file, as does one that finds
// no room. The chunks are used again after close.
type uploadSpool struct {
	room   *readAheads
	limit  int64 // of what all have in memory
	chunks []*readAheadChunk
	file   *os.File // or nil
	size   int64

	// net/http may still read the body of a PUT that has failed, in a goroutine of its
	// own, when the upload is over.
	mu     sync.RWMutex // held by ReadAt and close
	closed bool
}

// uploadReads are for what has no place in the spool yet.
var uploadReads = sync.Pool{New: func() any { return new([32 << 10]byte) }}

// fill reads r to its end, and gives sum what it reads. It reads into the chunk that has
// room left. A new one is taken only when something has arrived for it, as a client may
// send nothing for a long time.
func (u *uploadSpool) fill(r io.Reader, sum io.Writer) (int64, error) {
	buf := uploadReads.Get().(*[32 << 10]byte)
	defer uploadReads.Put(buf)
	for {
		var n int
		var err error
		if used := u.size % readAheadChunkSize; u.file == nil && used > 0 {
			free := u.chunks[len(u.chunks)-1][used:]
			n, err = r.Read(free)
			_, _ = sum.Write(free[:n]) // a hash returns no error
			u.size += int64(n)
		} else {
			n, err = r.Read(buf[:])
			_, _ = sum.Write(buf[:n])
			if _, err := u.Write(buf[:n]); err != nil {
				return u.size, err
			}
		}
		if err == io.EOF {
			return u.size, nil
		}
		if err != nil {
			return u.size, err
		}
	}
}

func (u *uploadSpool) Write(p []byte) (int, error) {
	n := 0
	for u.file == nil && n < len(p) {
		used := u.size % readAheadChunkSize
		if used == 0 {
			if u.size == uploadMemory || !u.room.takeMemory(readAheadChunkSize, u.limit) {
				if err := u.toFile(); err != nil {
					return n, err
				}
				break
			}
			u.chunks = append(u.chunks, readAheadChunks.Get().(*readAheadChunk))
		}
		k := copy(u.chunks[len(u.chunks)-1][used:], p[n:])
		n += k
		u.size += int64(k)
	}
	if n == len(p) {
		return n, nil
	}
	k, err := u.file.Write(p[n:])
	u.size += int64(k)
	return n + k, err
}

// toFile moves the upload to a file, where the rest goes as well.
func (u *uploadSpool) toFile() error {
	f, err := os.CreateTemp("", "cocoon-upload-*")
	if err != nil {
		return err
	}
	_, err = io.Copy(f, io.NewSectionReader(u, 0, u.size))
	u.giveChunks()
	u.file = f
	return err
}

// ReadAt copies what it reads, and reads nothing after close.
func (u *uploadSpool) ReadAt(p []byte, at int64) (int, error) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	if u.closed {
		return 0, os.ErrClosed
	}
	if u.file != nil {
		return u.file.ReadAt(p, at)
	}
	n := 0
	for n < len(p) && at < u.size {
		i := at / readAheadChunkSize
		k := copy(p[n:], u.chunks[i][at%readAheadChunkSize:min(readAheadChunkSize, u.size-i*readAheadChunkSize)])
		n += k
		at += int64(k)
	}
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

// parts adds to list the parts of a blob from the first on, as many as the list
// has room for. Those of a file are read into buf.
func (u *uploadSpool) parts(list [][]byte, first int, buf []byte) ([][]byte, error) {
	for at := int64(first) * blockSize; at < u.size && len(list) < cap(list); at += blockSize {
		n := min(blockSize, u.size-at)
		if u.file == nil {
			from := at % readAheadChunkSize
			list = append(list, u.chunks[at/readAheadChunkSize][from:from+n])
			continue
		}
		part := buf[:n]
		if _, err := u.file.ReadAt(part, at); err != nil {
			return nil, err
		}
		buf = buf[n:]
		list = append(list, part)
	}
	return list, nil
}

func (u *uploadSpool) giveChunks() {
	for _, c := range u.chunks {
		readAheadChunks.Put(c)
	}
	u.room.giveMemory(int64(len(u.chunks)) * readAheadChunkSize)
	u.chunks = nil
}

// close can be called again.
func (u *uploadSpool) close() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.closed {
		u.closed = true
		u.giveChunks()
		closeFile(u.file)
	}
}
