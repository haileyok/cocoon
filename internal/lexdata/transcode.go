package lexdata

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"math"
	"slices"
	"strconv"
	"sync"
	"unicode/utf8"

	"github.com/jcalabro/atmos/cbor"
)

// AppendStoredRecordJSON appends to dst what encoding/json, without HTML
// escaping, writes for the object DecodeStoredRecord(b) returns. Its errors are
// that function's; dst is then returned as it was.
func AppendStoredRecordJSON(dst, b []byte) ([]byte, error) {
	return appendRecordJSON(dst, b, DecodeStoredRecord)
}

// AppendRecordJSON is AppendStoredRecordJSON for DecodeCBOR.
func AppendRecordJSON(dst, b []byte) ([]byte, error) {
	return appendRecordJSON(dst, b, DecodeCBOR)
}

func appendRecordJSON(dst, b []byte, decode func([]byte) (map[string]any, error)) ([]byte, error) {
	if out, ok := transcode(dst, b); ok {
		return out, nil
	}
	obj, err := decode(b)
	if err != nil {
		return dst, err
	}
	return appendJSON(dst, obj)
}

// appendJSON appends v as encoding/json writes it without HTML escaping.
func appendJSON(dst []byte, v any) ([]byte, error) {
	buf := bytes.NewBuffer(dst)
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return dst, err
	}
	return buf.Bytes()[:buf.Len()-1], nil // it ends with a newline
}

// AppendJSONString appends s as encoding/json writes it without HTML escaping.
func AppendJSONString[T []byte | string](dst []byte, s T) []byte {
	if out, ok := appendString(dst, s); ok {
		return out
	}
	out, _ := appendJSON(dst, string(s)) // a string has no error
	return out
}

// transcode goes from a record's DAG-CBOR to its JSON in one pass, without the
// Go values in between, in about a tenth of the time. It is for records as they
// nearly always are. It returns false, and dst as it was, for everything else:
// what the decoders refuse, floats, which they treat differently, and objects
// that they take for something special, except a blob in today's shape. Those go
// the long way, so that its rules exist only once.
func transcode(dst, b []byte) ([]byte, bool) {
	const object = 5 // the major type
	if len(b) == 0 || len(b) > MaxCBORRecordSize || b[0]>>5 != object {
		return dst, false
	}
	t := transcoders.Get().(*transcoder)
	defer func() {
		t.b = nil
		if cap(t.ents) <= 1<<12 && cap(t.tmp) <= 1<<18 {
			transcoders.Put(t)
		}
	}()
	t.b, t.ents = b, t.ents[:0]
	out, pos, ok := t.value(dst, 0, 0)
	if !ok || pos != len(b) {
		return dst, false
	}
	return out, true
}

// maxTranscodeDepth is below the decoder's limit (cbor.MaxDepth).
const maxTranscodeDepth = 64

// entry is where a field's key is in the CBOR, and where the field is in the
// JSON, with the comma behind it.
type entry struct{ keyFrom, keyTo, from, to int }

type transcoder struct {
	b    []byte
	ents []entry // of the objects that are open, the innermost last
	tmp  []byte
}

var transcoders = sync.Pool{New: func() any { return new(transcoder) }}

var cidText = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// cid reads a link behind its tag, and appends its text.
func (t *transcoder) cid(dst []byte, pos int) ([]byte, int, bool) {
	// 37 bytes: a zero, then CID version 1, the codec (DAG-CBOR or raw), and
	// SHA-256 with its 32 bytes. Nothing else is allowed.
	const size = 2 + 37
	if len(t.b)-pos < size {
		return dst, 0, false
	}
	b := t.b[pos : pos+size]
	if string(b[:4]) != "\x58\x25\x00\x01" || b[4] != 0x71 && b[4] != 0x55 || string(b[5:7]) != "\x12\x20" {
		return dst, 0, false
	}
	return cidText.AppendEncode(append(dst, 'b'), b[3:]), pos + size, true
}

// value appends the value at pos and returns the position behind it.
func (t *transcoder) value(dst []byte, pos, depth int) ([]byte, int, bool) {
	b := t.b
	if depth > maxTranscodeDepth || pos >= len(b) {
		return dst, 0, false
	}
	first := b[pos]
	major, arg, pos, err := cbor.ReadHeader(b, pos)
	if err != nil {
		return dst, 0, false
	}
	switch major {
	case 0: // a positive integer
		if arg > math.MaxInt64 {
			return dst, 0, false
		}
		return strconv.AppendInt(dst, int64(arg), 10), pos, true
	case 1: // a negative one
		if arg > math.MaxInt64 {
			return dst, 0, false
		}
		return strconv.AppendInt(dst, -1-int64(arg), 10), pos, true
	case 2: // bytes
		if arg > uint64(len(b)-pos) {
			return dst, 0, false
		}
		end := pos + int(arg)
		dst = append(dst, `{"$bytes":"`...)
		dst = base64.RawStdEncoding.AppendEncode(dst, b[pos:end])
		return append(dst, `"}`...), end, true
	case 3: // text
		if arg > uint64(len(b)-pos) {
			return dst, 0, false
		}
		end := pos + int(arg)
		dst, ok := appendString(dst, b[pos:end])
		return dst, end, ok
	case 4:
		return t.array(dst, pos, arg, depth)
	case 5:
		return t.object(dst, pos, arg, depth)
	case 6:
		if arg != 42 {
			return dst, 0, false
		}
		dst = append(dst, `{"$link":"`...)
		dst, pos, ok := t.cid(dst, pos)
		return append(dst, `"}`...), pos, ok
	}
	switch first {
	case 0xf4:
		return append(dst, "false"...), pos, true
	case 0xf5:
		return append(dst, "true"...), pos, true
	case 0xf6:
		return append(dst, "null"...), pos, true
	}
	return dst, 0, false // a float
}

func (t *transcoder) array(dst []byte, pos int, n uint64, depth int) ([]byte, int, bool) {
	if n > MaxCBORContainerLen {
		return dst, 0, false
	}
	dst = append(dst, '[')
	for i := range n {
		if i > 0 {
			dst = append(dst, ',')
		}
		var ok bool
		if dst, pos, ok = t.value(dst, pos, depth+1); !ok {
			return dst, 0, false
		}
	}
	return append(dst, ']'), pos, true
}

func (t *transcoder) object(dst []byte, pos int, n uint64, depth int) ([]byte, int, bool) {
	b := t.b
	if n > MaxCBORContainerLen {
		return dst, 0, false
	}
	if n == 4 && depth > 0 && bytes.HasPrefix(b[pos:], []byte(blobStart)) {
		return t.blob(dst, pos)
	}
	outer, start := len(t.ents), len(dst)+1
	dst = append(dst, '{')
	sorted, mimeType, cid := true, false, false
	for i := range n {
		keyFrom, keyTo, at, err := cbor.ReadTextKey(b, pos)
		if err != nil || keyTo-keyFrom > MaxObjectKeyLen {
			return dst, 0, false
		}
		key := b[keyFrom:keyTo]
		if i > 0 {
			prev := t.ents[len(t.ents)-1]
			if cbor.CheckMapKeyOrder(b, prev.keyFrom, prev.keyTo, keyFrom, keyTo) != nil {
				return dst, 0, false
			}
			sorted = sorted && bytes.Compare(b[prev.keyFrom:prev.keyTo], key) < 0
		}
		switch string(key) {
		case "$link", "$bytes":
			return dst, 0, false
		case "mimeType":
			mimeType = true
		case "cid":
			cid = true
		case "$type":
			// Text that isn't empty, and not a blob in another shape.
			if at >= len(b) || b[at]>>5 != 3 || b[at] == 0x60 || bytes.HasPrefix(b[at:], []byte("\x64blob")) {
				return dst, 0, false
			}
		}
		// The value's own entries come behind this one, and go before it ends.
		t.ents = append(t.ents, entry{keyFrom: keyFrom, keyTo: keyTo, from: len(dst)})
		var ok bool
		if dst, ok = appendString(dst, key); !ok {
			return dst, 0, false
		}
		dst = append(dst, ':')
		if dst, pos, ok = t.value(dst, at, depth+1); !ok {
			return dst, 0, false
		}
		dst = append(dst, ',')
		t.ents[len(t.ents)-1].to = len(dst)
	}
	if n == 2 && mimeType && cid { // perhaps an old blob
		return dst, 0, false
	}
	if ents := t.ents[outer:]; !sorted {
		// DAG-CBOR sorts keys by length first, encoding/json by their bytes.
		slices.SortFunc(ents, func(x, y entry) int {
			return bytes.Compare(b[x.keyFrom:x.keyTo], b[y.keyFrom:y.keyTo])
		})
		t.tmp = append(t.tmp[:0], dst[start:]...)
		dst = dst[:start]
		for _, e := range ents {
			dst = append(dst, t.tmp[e.from-start:e.to-start]...)
		}
	}
	t.ents = t.ents[:outer]
	if n > 0 {
		dst = dst[:len(dst)-1] // the last comma
	}
	return append(dst, '}'), pos, true
}

// blobStart is how the fields of a blob in today's shape start. DAG-CBOR sorts
// them as ref, size, $type, mimeType.
const blobStart = "\x63ref\xd8\x2a"

// blob appends the blob whose fields start at pos, in the order that
// Blob.MarshalJSON gives them.
func (t *transcoder) blob(dst []byte, pos int) ([]byte, int, bool) {
	b := t.b
	dst = append(dst, `{"$type":"blob","ref":{"$link":"`...)
	dst, pos, ok := t.cid(dst, pos+len(blobStart))
	if !ok || !bytes.HasPrefix(b[pos:], []byte("\x64size")) {
		return dst, 0, false
	}
	major, size, pos, err := cbor.ReadHeader(b, pos+len("\x64size"))
	if err != nil || major != 0 || size > math.MaxInt64 {
		return dst, 0, false
	}
	const typeAndMime = "\x65$type\x64blob\x68mimeType"
	if !bytes.HasPrefix(b[pos:], []byte(typeAndMime)) {
		return dst, 0, false
	}
	major, n, pos, err := cbor.ReadHeader(b, pos+len(typeAndMime))
	if err != nil || major != 3 || n > uint64(len(b)-pos) {
		return dst, 0, false
	}
	end := pos + int(n)
	// Blob.MarshalJSON does escape HTML.
	if mime := b[pos:end]; isPlain(mime) && !bytes.ContainsAny(mime, "<>&") {
		dst = append(dst, `"},"mimeType":"`...)
		dst = append(dst, mime...)
	} else {
		return dst, 0, false
	}
	dst = append(dst, `","size":`...)
	dst = strconv.AppendUint(dst, size, 10)
	return append(dst, '}'), end, true
}

const (
	lowBits  = 0x0101010101010101
	highBits = 0x8080808080808080
)

// notPlain looks at 8 bytes at once. It is not 0 if one of them isn't ASCII or
// has to be escaped. It may also be so for a byte behind such a one.
func notPlain(x uint64) uint64 {
	quote, backslash := x^(lowBits*'"'), x^(lowBits*'\\')
	return (x | (x - lowBits*0x20) | (quote - lowBits) | (backslash - lowBits)) & highBits
}

func load64[T []byte | string](s T, i int) uint64 {
	s = s[i : i+8]
	return uint64(s[0]) | uint64(s[1])<<8 | uint64(s[2])<<16 | uint64(s[3])<<24 |
		uint64(s[4])<<32 | uint64(s[5])<<40 | uint64(s[6])<<48 | uint64(s[7])<<56
}

func isPlainByte(c byte) bool { return c >= 0x20 && c < utf8.RuneSelf && c != '"' && c != '\\' }

// isPlain reports whether s is the same in JSON.
func isPlain[T []byte | string](s T) bool {
	i := 0
	for ; i+8 <= len(s); i += 8 {
		if notPlain(load64(s, i)) != 0 {
			return false
		}
	}
	for ; i < len(s); i++ {
		if !isPlainByte(s[i]) {
			return false
		}
	}
	return true
}

// appendString appends s in quotes, or returns false if it isn't UTF-8.
func appendString[T []byte | string](dst []byte, s T) ([]byte, bool) {
	dst = append(dst, '"')
	if isPlain(s) {
		dst = append(dst, s...)
		return append(dst, '"'), true
	}
	const hex = "0123456789abcdef"
	from := len(dst) - 1
	copied := 0
	for i := 0; i < len(s); {
		if i+8 <= len(s) && notPlain(load64(s, i)) == 0 {
			i += 8
			continue
		}
		c := s[i]
		if isPlainByte(c) {
			i++
			continue
		}
		if c >= utf8.RuneSelf {
			r, size := utf8.DecodeRuneInString(string(s[i:min(len(s), i+utf8.UTFMax)]))
			if r == utf8.RuneError && size == 1 {
				return dst[:from], false
			}
			// JavaScript took these two for the end of a line.
			if r == '\u2028' || r == '\u2029' {
				dst = append(dst, s[copied:i]...)
				dst = append(dst, `\u202`...)
				dst = append(dst, hex[r&15])
				copied = i + size
			}
			i += size
			continue
		}
		dst = append(dst, s[copied:i]...)
		switch c {
		case '"', '\\':
			dst = append(dst, '\\', c)
		case '\b':
			dst = append(dst, '\\', 'b')
		case '\f':
			dst = append(dst, '\\', 'f')
		case '\n':
			dst = append(dst, '\\', 'n')
		case '\r':
			dst = append(dst, '\\', 'r')
		case '\t':
			dst = append(dst, '\\', 't')
		default:
			dst = append(dst, '\\', 'u', '0', '0', hex[c>>4], hex[c&15])
		}
		i++
		copied = i
	}
	dst = append(dst, s[copied:]...)
	return append(dst, '"'), true
}
