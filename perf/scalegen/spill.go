package main

import (
	"bufio"
	"cmp"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/haileyok/cocoon/internal/backlinks"
	"github.com/haileyok/cocoon/recording_blockstore"
	"github.com/jcalabro/atmos/cbor"
)

// spill holds all accounts' commits until cocoon's database is written. Every
// account posts at its own times, so the rows of a real database are in the
// order of time, with the accounts mixed. One file holds the commits of a
// stretch of time; the writer reads them one after the other and sorts each.
type spill struct {
	dir   string
	from  int64
	step  int64
	parts []*part
	sizes []int64 // of the parts, when it was opened for reading
}

type part struct {
	mu  sync.Mutex
	n   int // bytes since the last flush
	f   *os.File
	w   *bufio.Writer
	err error
}

func newSpill(dir string, from, to int64, n int) (*spill, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &spill{dir: dir, from: from, step: (to-from)/int64(n) + 1}
	for i := range n {
		f, err := os.Create(s.path(i))
		if err != nil {
			return nil, err
		}
		s.parts = append(s.parts, &part{f: f, w: bufio.NewWriterSize(f, 1<<20)})
	}
	return s, nil
}

// openSpill opens one that was closed.
func openSpill(dir string) (*spill, error) {
	s := &spill{dir: dir}
	for {
		info, err := os.Stat(s.path(len(s.sizes)))
		if errors.Is(err, fs.ErrNotExist) && len(s.sizes) > 0 {
			return s, nil
		} else if err != nil {
			return nil, err
		}
		s.sizes = append(s.sizes, info.Size())
	}
}

func (s *spill) path(i int) string { return filepath.Join(s.dir, fmt.Sprintf("part-%04d", i)) }

func (s *spill) add(t int64, b []byte) error {
	p := s.parts[min(max((t-s.from)/s.step, 0), int64(len(s.parts)-1))]
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.err == nil {
		_, p.err = p.w.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(b))))
	}
	if p.err == nil {
		_, p.err = p.w.Write(b)
	}
	if p.n += len(b); p.n > 1<<20 {
		paid(p.f, p.n)
		p.n = 0
	}
	return p.err
}

func (s *spill) close() error {
	for _, p := range s.parts {
		if err := cmp.Or(p.err, p.w.Flush(), p.f.Close()); err != nil {
			return err
		}
		p.w = nil
	}
	return nil
}

// spilled is a commit as it is read back.
type spilled struct {
	commit
	acct    int
	genesis bool
	links   []*int64 // records.backlink of each change
}

// read returns the commits of part i in the order of time.
func (s *spill) read(i int) ([]*spilled, error) {
	b, err := os.ReadFile(s.path(i))
	if err != nil {
		return nil, err
	}
	var out []*spilled
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, io.ErrUnexpectedEOF
		}
		n := int(binary.LittleEndian.Uint32(b))
		c, err := decodeCommit(b[4 : 4+n])
		if err != nil {
			return nil, err
		}
		out = append(out, c)
		b = b[4+n:]
	}
	slices.SortFunc(out, func(a, b *spilled) int { return cmp.Or(cmp.Compare(a.t, b.t), cmp.Compare(a.acct, b.acct)) })
	return out, nil
}

type encoder []byte

func (e *encoder) num(v int64)   { *e = binary.AppendVarint(*e, v) }
func (e *encoder) str(s string)  { e.num(int64(len(s))); *e = append(*e, s...) }
func (e *encoder) raw(b []byte)  { e.num(int64(len(b))); *e = append(*e, b...) }
func (e *encoder) flag(b bool)   { *e = append(*e, map[bool]byte{true: 1}[b]) }
func (e *encoder) id(c cbor.CID) { e.raw(cidBytes(c)) }

func cidBytes(c cbor.CID) []byte {
	if !c.Defined() {
		return nil
	}
	return c.Bytes()
}

func encodeCommit(buf []byte, a *account, c *commit, genesis bool) []byte {
	e := encoder(buf)
	e.num(int64(a.idx))
	e.num(c.t)
	e.flag(genesis)
	e.flag(c.imported)
	e.str(c.rev)
	e.id(c.cid)
	e.num(int64(len(c.changes)))
	for _, ch := range c.changes {
		e.flag(ch.del)
		e.flag(ch.update)
		e.num(int64(ch.rec.kind))
		e.str(ch.rec.rkey)
		e.id(ch.prev)
		if ch.del {
			continue
		}
		e.id(ch.rec.cid)
		e.raw(ch.rec.value)
		link := backlinks.Key(a.did, ch.rec.collection, ch.rec.value)
		e.flag(link != nil)
		if link != nil {
			e.num(*link)
		}
		e.blobs(ch.rec.blobs)
	}
	e.num(int64(len(c.blocks)))
	for _, b := range c.blocks {
		e.id(b.CID)
		e.raw(b.Data)
	}
	e.num(int64(len(c.removed)))
	for _, r := range c.removed {
		e.id(r)
	}
	e.blobs(c.uploads)
	e.raw(c.car)
	if len(c.car) > 0 {
		e.str(c.since)
		e.id(c.prevData)
	}
	return e
}

func (e *encoder) blobs(bs []blob) {
	e.num(int64(len(bs)))
	for _, b := range bs {
		e.id(b.cid)
		e.num(int64(b.size))
		e.num(int64(b.n))
	}
}

type decoder struct {
	b   []byte
	err error
}

func (d *decoder) num() int64 {
	v, n := binary.Varint(d.b)
	if n <= 0 {
		d.err = io.ErrUnexpectedEOF
		return 0
	}
	d.b = d.b[n:]
	return v
}

func (d *decoder) raw() []byte {
	n := int(d.num())
	if n < 0 || n > len(d.b) {
		d.err = io.ErrUnexpectedEOF
		return nil
	}
	b := d.b[:n:n]
	d.b = d.b[n:]
	return b
}

func (d *decoder) flag() bool {
	if len(d.b) == 0 {
		d.err = io.ErrUnexpectedEOF
		return false
	}
	v := d.b[0] == 1
	d.b = d.b[1:]
	return v
}

func (d *decoder) id() cbor.CID {
	b := d.raw()
	if len(b) == 0 {
		return cbor.CID{}
	}
	c, err := cbor.ParseCIDBytes(b)
	if err != nil {
		d.err = err
	}
	return c
}

func (d *decoder) blobs() []blob {
	var out []blob
	for range d.num() {
		out = append(out, blob{cid: d.id(), size: int(d.num()), n: int(d.num())})
	}
	return out
}

func decodeCommit(b []byte) (*spilled, error) {
	d := &decoder{b: b}
	c := &spilled{acct: int(d.num())}
	c.t = d.num()
	c.genesis, c.imported = d.flag(), d.flag()
	c.rev = string(d.raw())
	c.cid = d.id()
	for range d.num() {
		ch := change{del: d.flag(), update: d.flag()}
		k := kind(d.num())
		ch.rec = &record{kind: k, collection: collections[k], rkey: string(d.raw())}
		ch.prev = d.id()
		var link *int64
		if !ch.del {
			ch.rec.cid, ch.rec.value = d.id(), d.raw()
			if d.flag() {
				v := d.num()
				link = &v
			}
			ch.rec.blobs = d.blobs()
		}
		c.changes = append(c.changes, ch)
		c.links = append(c.links, link)
		if d.err != nil {
			return nil, d.err
		}
	}
	for range d.num() {
		c.blocks = append(c.blocks, recording_blockstore.Block{CID: d.id(), Data: d.raw()})
	}
	for range d.num() {
		c.removed = append(c.removed, d.id())
	}
	c.uploads = d.blobs()
	if c.car = d.raw(); len(c.car) > 0 {
		c.since, c.prevData = string(d.raw()), d.id()
	}
	return c, d.err
}
