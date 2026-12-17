// Command snapsync puts a server's state directory back as it was in a snapshot
// by writing only what a run changed. A plain copy of a snapshot with 100,000
// accounts would write more than 100 GB before every run.
//
//	snapsync index SNAPSHOT     once, when a snapshot is finished
//	snapsync restore SNAPSHOT DIR
//
// WRITE_MB in the environment limits how many MB it writes a second.
//
// A file whose size and modification time are those of the snapshot's has not
// changed. Of a changed file, only blocks with another checksum are copied if it
// is large, which needs the index. Nothing of DIR is left in the page cache: each
// run starts as after a reboot, whatever ran before.
package main

import (
	"bufio"
	"encoding/gob"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"
)

const (
	indexName = ".snapsync"
	large     = 64 << 20
	blockSize = 4096 // SQLite's page: a run changes a few everywhere
	readers   = 16
)

// index has the checksums of each large file's blocks, by path.
type index map[string][]uint64

func main() {
	log.SetFlags(0)
	var err error
	switch {
	case len(os.Args) == 3 && os.Args[1] == "index":
		err = makeIndex(os.Args[2])
	case len(os.Args) == 4 && os.Args[1] == "restore":
		err = restore(os.Args[2], os.Args[3])
	default:
		err = errors.New("usage: snapsync index SNAPSHOT | restore SNAPSHOT DIR")
	}
	if err != nil {
		log.Fatal("snapsync: ", err)
	}
}

func makeIndex(snap string) error {
	ix := index{}
	err := filepath.WalkDir(snap, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		info, err := d.Info()
		if err != nil || info.Size() < large {
			return err
		}
		rel, _ := filepath.Rel(snap, path)
		ix[rel], err = checksums(path, info.Size())
		return err
	})
	if err != nil {
		return err
	}
	f, err := os.Create(filepath.Join(snap, indexName))
	if err != nil {
		return err
	}
	if err := gob.NewEncoder(f).Encode(ix); err != nil {
		return err
	}
	return f.Close()
}

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// checksum is two that processors have instructions for.
func checksum(b []byte) uint64 {
	return uint64(crc32.Checksum(b, castagnoli))<<32 | uint64(crc32.ChecksumIEEE(b))
}

// checksums reads a file past the page cache.
func checksums(path string, size int64) ([]uint64, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECT, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := make([]uint64, (size+blockSize-1)/blockSize)
	var next atomic.Int64
	return out, parallel(readers, func() error {
		const span = 256 // blocks read at a time
		raw := make([]byte, span*blockSize+4096)
		at := int(-uintptr(unsafe.Pointer(&raw[0])) & 4095)
		buf := raw[at : at+span*blockSize]
		for {
			i := next.Add(span) - span
			if i >= int64(len(out)) {
				return nil
			}
			n, err := f.ReadAt(buf, i*blockSize)
			if err != nil && err != io.EOF {
				return err
			}
			if want := min(size-i*blockSize, int64(len(buf))); int64(n) != want {
				return fmt.Errorf("%s: read %d bytes at %d, want %d", path, n, i*blockSize, want)
			}
			for b := buf[:n]; len(b) > 0; i++ {
				k := min(len(b), blockSize)
				out[i] = checksum(b[:k])
				b = b[k:]
			}
		}
	})
}

func parallel(n int, do func() error) error {
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { errs[i] = do() })
	}
	wg.Wait()
	return errors.Join(errs...)
}

// pace holds writers back to WRITE_MB.
var pace = func() func(n int) {
	limit, _ := strconv.ParseFloat(os.Getenv("WRITE_MB"), 64)
	began := time.Now()
	var written atomic.Int64
	return func(n int) {
		if total := written.Add(int64(n)); limit > 0 {
			time.Sleep(time.Duration(float64(total)/limit*1e3) - time.Since(began))
		}
	}
}()

type pacedReader struct{ io.Reader }

func (r pacedReader) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	pace(n)
	return n, err
}

type entry struct {
	rel  string
	info fs.FileInfo
}

func restore(snap, dir string) error {
	began := time.Now()
	ix := index{}
	if f, err := os.Open(filepath.Join(snap, indexName)); err == nil {
		err = gob.NewDecoder(bufio.NewReader(f)).Decode(&ix)
		f.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", indexName, err)
		}
	}
	// WalkDir does not follow a link that it starts at.
	snap, err := filepath.EvalSymlinks(snap)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if real, err := filepath.EvalSymlinks(dir); err != nil || real == snap {
		return fmt.Errorf("%s is the snapshot itself (%w)", dir, err)
	}
	var files []entry
	want := map[string]bool{".": true}
	err = filepath.WalkDir(snap, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(snap, path)
		if rel == indexName {
			return nil
		}
		want[rel] = true
		to := filepath.Join(dir, rel)
		switch {
		case d.IsDir():
			return os.MkdirAll(to, 0o755)
		case d.Type()&fs.ModeSymlink != 0:
			at, err := os.Readlink(path)
			if err != nil {
				return err
			}
			_ = os.Remove(to)
			return os.Symlink(at, to)
		}
		info, err := d.Info()
		files = append(files, entry{rel, info})
		return err
	})
	if err != nil {
		return err
	}
	removed := 0
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		if want[rel] {
			return nil
		}
		removed++
		if err := os.RemoveAll(path); err != nil {
			return err
		}
		if d.IsDir() {
			return fs.SkipDir
		}
		return nil
	})
	if err != nil {
		return err
	}
	var next, changed, written atomic.Int64
	err = parallel(readers, func() error {
		for {
			i := int(next.Add(1)) - 1
			if i >= len(files) {
				return nil
			}
			n, err := restoreFile(filepath.Join(snap, files[i].rel), filepath.Join(dir, files[i].rel), files[i].info, ix[files[i].rel])
			if err != nil {
				return err
			}
			if n >= 0 {
				changed.Add(1)
				written.Add(n)
			}
		}
	})
	if err != nil {
		return err
	}
	log.Printf("snapsync: %d files, %d had changed, %d were new; wrote %d MB in %s", len(files), changed.Load(), removed, written.Load()>>20, time.Since(began).Round(100*time.Millisecond))
	return nil
}

// restoreFile returns how many bytes it wrote, or -1 if the file was right.
func restoreFile(from, to string, want fs.FileInfo, sums []uint64) (int64, error) {
	have, err := os.Lstat(to)
	if err == nil && have.Mode().IsRegular() && have.Size() == want.Size() && have.ModTime().Equal(want.ModTime()) {
		f, err := os.Open(to)
		if err != nil {
			return 0, err
		}
		defer f.Close()
		return -1, forget(f)
	}
	in, err := os.Open(from)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_RDWR|os.O_CREATE, want.Mode().Perm()|0o600)
	if err != nil {
		return 0, err
	}
	defer out.Close()
	var written int64
	if have != nil && sums != nil {
		if err := out.Truncate(want.Size()); err != nil {
			return 0, err
		}
		if err := out.Sync(); err != nil { // the checksums are of what is on the disk
			return 0, err
		}
		now, err := checksums(to, want.Size())
		if err != nil {
			return 0, err
		}
		var next, n atomic.Int64
		if err := parallel(readers, func() error {
			buf := make([]byte, blockSize)
			for {
				i := next.Add(1) - 1
				if i >= int64(len(sums)) {
					return nil
				}
				if now[i] == sums[i] {
					continue
				}
				k, err := in.ReadAt(buf, i*blockSize)
				if err != nil && err != io.EOF {
					return err
				}
				if _, err := out.WriteAt(buf[:k], i*blockSize); err != nil {
					return err
				}
				n.Add(int64(k))
				pace(k)
			}
		}); err != nil {
			return 0, err
		}
		written = n.Load()
	} else {
		if err := out.Truncate(0); err != nil {
			return 0, err
		}
		if written, err = io.CopyBuffer(struct{ io.Writer }{out}, pacedReader{in}, make([]byte, 1<<20)); err != nil {
			return 0, err
		}
	}
	if err := forget(out); err != nil {
		return 0, err
	}
	_ = forget(in)
	return written, os.Chtimes(to, want.ModTime(), want.ModTime())
}

// forget writes a file out and drops it from the page cache.
func forget(f *os.File) error {
	if err := syscall.Fdatasync(int(f.Fd())); err != nil {
		return err
	}
	const dontNeed = 4 // POSIX_FADV_DONTNEED
	if _, _, e := syscall.Syscall6(syscall.SYS_FADVISE64, f.Fd(), 0, 0, dontNeed, 0, 0); e != 0 {
		return e
	}
	return nil
}
