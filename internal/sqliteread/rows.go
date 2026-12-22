package sqliteread

import (
	"encoding/binary"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mattn/go-sqlite3"
)

// The tags of a value; see sqliteread.h.
const (
	tagNull = iota
	tagInt
	tagFloat
	tagText
	tagBlob
)

// MaxBytes is the most that one answer may take in memory. A query whose rows
// are larger fails with ErrTooLarge. It is above what the largest page of
// records takes: 100 of 1 MiB.
const MaxBytes = 128 << 20

// Rows is the whole answer to a query. Next goes to the next row, whose columns
// the other methods then take in order. Close it when nothing uses what Bytes
// returned any more.
type Rows struct {
	buf  []byte
	pos  int
	n    int // rows
	next int // of the row that Next goes to
}

// keepBuffer is the largest buffer kept for the next query.
const keepBuffer = 1 << 20

var rowsPool = sync.Pool{New: func() any { return &Rows{buf: make([]byte, 0, 16<<10)} }}

func newRows() *Rows { return rowsPool.Get().(*Rows) }

// Close lets the memory of r be used again.
func (r *Rows) Close() {
	if cap(r.buf) > keepBuffer {
		return
	}
	*r = Rows{buf: r.buf[:0]}
	rowsPool.Put(r)
}

// Len is how many rows there are. It is 0 for nil.
func (r *Rows) Len() int {
	if r == nil {
		return 0
	}
	return r.n
}

// Next goes to the next row, if there is one. All columns of the row before it
// must have been taken.
func (r *Rows) Next() bool {
	if r.next == r.n {
		return false
	}
	r.next++
	return true
}

// Join is for rows of a number and a piece of a long value, up to a row of NULLs or the
// last one. It puts the pieces one after the other, where they are, and returns them with
// the number of the last one, and whether there was no row of NULLs. The rows can't be read
// again.
func (r *Rows) Join() (value []byte, last int64, all bool) {
	n := 0
	for r.Next() {
		if r.buf[r.pos] == tagNull {
			return r.buf[:n:n], last, false
		}
		last = r.Int()
		n += copy(r.buf[n:], r.Bytes())
	}
	return r.buf[:n:n], last, true
}

// Rewind goes back to the start, before the first row.
func (r *Rows) Rewind() { r.pos, r.next = 0, 0 }

// Skip passes over n columns.
func (r *Rows) Skip(n int) {
	for range n {
		r.value()
	}
}

// value returns the next column: its tag, and its bytes without tag and length.
func (r *Rows) value() (tag byte, b []byte) {
	tag = r.buf[r.pos]
	from := r.pos + 1
	size := 0
	switch tag {
	case tagInt, tagFloat:
		size = 8
	case tagText, tagBlob:
		size = int(binary.LittleEndian.Uint32(r.buf[from:]))
		from += 4
	}
	r.pos = from + size
	return tag, r.buf[from:r.pos:r.pos]
}

// Bytes is the next column's text or blob, or a number as text. It is nil for
// NULL and not nil for an empty value. It is valid until Close.
func (r *Rows) Bytes() []byte {
	tag, b := r.value()
	switch tag {
	case tagNull:
		return nil
	case tagInt:
		return strconv.AppendInt(nil, int64(binary.LittleEndian.Uint64(b)), 10)
	case tagFloat:
		return strconv.AppendFloat(nil, math.Float64frombits(binary.LittleEndian.Uint64(b)), 'g', -1, 64)
	}
	return b
}

// String is Bytes as a string of its own; NULL is "".
func (r *Rows) String() string { return string(r.Bytes()) }

// StringPtr is String, but nil for NULL.
func (r *Rows) StringPtr() *string {
	b := r.Bytes()
	if b == nil {
		return nil
	}
	s := string(b)
	return &s
}

// Int is the next column as an integer. NULL, and text that isn't a number, are 0.
func (r *Rows) Int() int64 {
	tag, b := r.value()
	switch tag {
	case tagInt:
		return int64(binary.LittleEndian.Uint64(b))
	case tagFloat:
		return int64(math.Float64frombits(binary.LittleEndian.Uint64(b)))
	case tagNull:
		return 0
	}
	n, _ := strconv.ParseInt(string(b), 10, 64)
	return n
}

// Time is the next column as the driver reads a column declared as a time: text,
// or a Unix time in seconds or, if it is that large, milliseconds. NULL, and what
// isn't a time, is the zero time.
func (r *Rows) Time() time.Time {
	tag, b := r.value()
	switch tag {
	case tagInt:
		n := int64(binary.LittleEndian.Uint64(b))
		if n > 1e12 || n < -1e12 {
			return time.Unix(0, n*int64(time.Millisecond)).UTC()
		}
		return time.Unix(n, 0).UTC()
	case tagText:
		s := strings.TrimSuffix(string(b), "Z")
		for _, format := range sqlite3.SQLiteTimestampFormats {
			if t, err := time.ParseInLocation(format, s, time.UTC); err == nil {
				return t
			}
		}
	}
	return time.Time{}
}

// TimePtr is Time, but nil for NULL.
func (r *Rows) TimePtr() *time.Time {
	if r.buf[r.pos] == tagNull {
		r.pos++
		return nil
	}
	t := r.Time()
	return &t
}

// Bool tells if the next column is a number other than 0.
func (r *Rows) Bool() bool { return r.Int() != 0 }

// Builder makes Rows of what another database driver returned, so that its
// callers can be the same.
type Builder struct{ r *Rows }

func NewBuilder() *Builder { return &Builder{r: newRows()} }

// Add appends a row.
func (b *Builder) Add(row []any) error {
	for _, v := range row {
		switch t := v.(type) {
		case bool:
			v = int64(0)
			if t {
				v = int64(1)
			}
		case time.Time:
			v = t.Format(sqlite3.SQLiteTimestampFormats[0])
		}
		var err error
		if b.r.buf, err = appendValue(b.r.buf, v); err != nil {
			return err
		}
	}
	if len(b.r.buf) > MaxBytes {
		return ErrTooLarge
	}
	b.r.n++
	return nil
}

// Rows returns the rows added. The Builder can't be used any more.
func (b *Builder) Rows() *Rows { return b.r }

// appendValue appends v, a database/sql/driver value or a Go int.
func appendValue(b []byte, v any) ([]byte, error) {
	switch v := v.(type) {
	case nil:
		return append(b, tagNull), nil
	case int:
		return binary.LittleEndian.AppendUint64(append(b, tagInt), uint64(v)), nil
	case int64:
		return binary.LittleEndian.AppendUint64(append(b, tagInt), uint64(v)), nil
	case float64:
		return binary.LittleEndian.AppendUint64(append(b, tagFloat), math.Float64bits(v)), nil
	case string:
		if len(v) > math.MaxInt32 {
			return b, ErrTooLarge
		}
		return append(binary.LittleEndian.AppendUint32(append(b, tagText), uint32(len(v))), v...), nil
	case []byte:
		if len(v) > math.MaxInt32 {
			return b, ErrTooLarge
		}
		if v == nil {
			return append(b, tagNull), nil
		}
		return append(binary.LittleEndian.AppendUint32(append(b, tagBlob), uint32(len(v))), v...), nil
	}
	return b, fmt.Errorf("sqliteread: can't take a %T", v)
}
