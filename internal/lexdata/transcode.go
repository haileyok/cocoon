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
	return AppendJSON(dst, obj)
}

// AppendJSON appends v as encoding/json writes it without HTML escaping.
func AppendJSON(dst []byte, v any) ([]byte, error) {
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
	out, _ := AppendJSON(dst, string(s)) // a string has no error
	return out
}

// transcode goes from a record's DAG-CBOR to its JSON in one pass, without the
// Go values in between, in about a tenth of the time. It is for records as they
// nearly always are. It returns false, and dst as it was, for everything else:
// what the decoders refuse, floats, which they treat differently, and objects
// that they take for something special, except a blob in today's shape. Those go
// the long way, so that its rules exist only once.
func transcode(dst, b []byte) ([]byte, bool) {
	t := transcoders.Get().(*transcoder)
	out, ok := t.record(dst, b)
	if cap(t.ents) <= 1<<12 && cap(t.tmp) <= 1<<18 {
		transcoders.Put(t)
	}
	return out, ok
}

func (t *transcoder) record(dst, b []byte) ([]byte, bool) {
	const object = 5 // the major type
	if len(b) == 0 || len(b) > MaxCBORRecordSize || b[0]>>5 != object {
		return dst, false
	}
	if t.known >= maxKnownKeys {
		t.keys, t.known = keys{}, 0
	}
	t.b, t.ents = b, t.ents[:0]
	out, pos, ok := t.value(dst, 0, 0)
	t.b = nil
	if !ok || pos != len(b) {
		return dst, false
	}
	return out, true
}

// maxTranscodeDepth is below the decoder's limit (cbor.MaxDepth).
const maxTranscodeDepth = 64

// entry is where a field's key is in the CBOR, and where the field is in the
// JSON of its object, with the comma behind it.
type entry struct{ keyFrom, keyTo, from, to int32 }

type transcoder struct {
	b     []byte
	ents  []entry // of the objects that are open, the innermost last
	tmp   []byte
	keys  keys // the start of every object
	known int  // how many are behind it
}

var transcoders = sync.Pool{New: func() any { return new(transcoder) }}

// keys is an object's last key so far, with those before it. The records of a collection
// nearly always have the same few keys in the same order. So what was found out about
// them for one record is kept for the next.
type keys struct {
	cbor []byte // the last key, with its header of so many bytes
	head int
	json []byte // in quotes, with the colon
	keyFacts
	order []int   // of the fields in JSON, once an object that isn't sorted has ended here
	next  []*keys // what has come behind it
}

type keyFacts struct {
	sorted  bool // encoding/json has the keys so far in the same order
	isType  bool // the last one is $type, whose value matters
	oldBlob bool // an object of these keys and no more may be a blob in the old shape
}

// Records with unusual keys can't have a transcoder keep more than this.
const (
	maxKnownKeys = 1 << 10
	maxNextKeys  = 6
	maxKnownKey  = 64
)

// find returns the keys up to the one that b starts with, or nil.
func (k *keys) find(b []byte) *keys {
	for _, next := range k.next {
		if bytes.HasPrefix(b, next.cbor) {
			return next
		}
	}
	return nil
}

// learn keeps what is known about the key cbor, which came behind k.
func (t *transcoder) learn(k *keys, cbor []byte, head int, json []byte, facts keyFacts) *keys {
	if k == nil || t.known >= maxKnownKeys || len(k.next) >= maxNextKeys || len(cbor) > maxKnownKey {
		return nil
	}
	t.known++
	next := &keys{cbor: bytes.Clone(cbor), head: head, json: bytes.Clone(json), keyFacts: facts}
	k.next = append(k.next, next)
	return next
}

// key returns where the key at pos is, the i-th of its object, and what is to know about
// it after one with the facts it gets. It returns false if the decoders would refuse it,
// or if the object is something special.
func (t *transcoder) key(pos, i int, facts keyFacts) (int, int, keyFacts, bool) {
	b := t.b
	keyFrom, keyTo, _, err := cbor.ReadTextKey(b, pos)
	if err != nil || keyTo-keyFrom > MaxObjectKeyLen {
		return 0, 0, facts, false
	}
	key := b[keyFrom:keyTo]
	if i > 0 {
		prev := t.ents[len(t.ents)-1]
		if cbor.CheckMapKeyOrder(b, int(prev.keyFrom), int(prev.keyTo), keyFrom, keyTo) != nil {
			return 0, 0, facts, false
		}
		before := b[prev.keyFrom:prev.keyTo]
		// DAG-CBOR sorts keys by length first, encoding/json by their bytes.
		facts.sorted = facts.sorted && bytes.Compare(before, key) < 0
		facts.oldBlob = i == 1 && string(before) == "cid" && string(key) == "mimeType"
	}
	facts.isType = string(key) == "$type"
	return keyFrom, keyTo, facts, string(key) != "$link" && string(key) != "$bytes"
}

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
	// Most values are text of less than 256 bytes.
	if end := pos + 1 + int(first-0x60); first >= 0x60 && first < 0x78 && end <= len(b) {
		dst, ok := appendString(dst, b[pos+1:end])
		return dst, end, ok
	} else if first == 0x78 && pos+2 <= len(b) && b[pos+1] >= 24 {
		if end := pos + 2 + int(b[pos+1]); end <= len(b) {
			dst, ok := appendString(dst, b[pos+2:end])
			return dst, end, ok
		}
	}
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
	k := &t.keys // nil from the first key on that isn't known
	first := keyFacts{sorted: true}
	facts := &first
	for i := range n {
		var next *keys
		if k != nil && pos < len(b) {
			next = k.find(b[pos:])
		}
		// The value's own entries come behind this one, and go before it ends.
		if next != nil {
			t.ents = append(t.ents, entry{keyFrom: int32(pos + next.head), keyTo: int32(pos + len(next.cbor)), from: int32(len(dst) - start)})
			dst = append(dst, next.json...)
			k, facts = next, &next.keyFacts
			pos += len(k.cbor)
		} else {
			keyFrom, keyTo, its, ok := t.key(pos, int(i), *facts)
			if !ok {
				return dst, 0, false
			}
			from := len(dst)
			t.ents = append(t.ents, entry{keyFrom: int32(keyFrom), keyTo: int32(keyTo), from: int32(from - start)})
			dst, _ = appendString(dst, b[keyFrom:keyTo]) // it is UTF-8
			dst = append(dst, ':')
			k = t.learn(k, b[pos:keyTo], keyFrom-pos, dst[from:], its)
			facts = &its
			pos = keyTo
		}
		// Text that isn't empty, and not a blob in another shape.
		if facts.isType && (pos >= len(b) || b[pos]>>5 != 3 || b[pos] == 0x60 || bytes.HasPrefix(b[pos:], []byte("\x64blob"))) {
			return dst, 0, false
		}
		var ok bool
		if dst, pos, ok = t.value(dst, pos, depth+1); !ok {
			return dst, 0, false
		}
		dst = append(dst, ',')
		t.ents[len(t.ents)-1].to = int32(len(dst) - start)
	}
	if facts.oldBlob {
		return dst, 0, false
	}
	if ents := t.ents[outer:]; !facts.sorted {
		t.tmp = append(t.tmp[:0], dst[start:]...)
		dst = dst[:start]
		byKey := func(x, y entry) int { return bytes.Compare(b[x.keyFrom:x.keyTo], b[y.keyFrom:y.keyTo]) }
		if k == nil {
			slices.SortFunc(ents, byKey)
			for _, e := range ents {
				dst = append(dst, t.tmp[e.from:e.to]...)
			}
		} else {
			if k.order == nil {
				k.order = make([]int, len(ents))
				for i := range k.order {
					k.order[i] = i
				}
				slices.SortFunc(k.order, func(x, y int) int { return byKey(ents[x], ents[y]) })
			}
			for _, i := range k.order {
				dst = append(dst, t.tmp[ents[i].from:ents[i].to]...)
			}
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
	// With the second lowest bit turned, a quote is right behind the control characters.
	return (x | ((x ^ lowBits*2) - lowBits*0x21) | ((x ^ lowBits*'\\') - lowBits)) & highBits
}

func load64[T []byte | string](s T, i int) uint64 {
	s = s[i : i+8]
	return uint64(s[0]) | uint64(s[1])<<8 | uint64(s[2])<<16 | uint64(s[3])<<24 |
		uint64(s[4])<<32 | uint64(s[5])<<40 | uint64(s[6])<<48 | uint64(s[7])<<56
}

func isPlainByte(c byte) bool { return c >= 0x20 && c < utf8.RuneSelf && c != '"' && c != '\\' }

// isPlain reports whether s is the same in JSON.
func isPlain[T []byte | string](s T) bool {
	if len(s) >= 8 {
		for i := 0; i+8 < len(s); i += 8 {
			if notPlain(load64(s, i)) != 0 {
				return false
			}
		}
		return notPlain(load64(s, len(s)-8)) == 0 // the rest, and what comes before it once more
	}
	for i := range len(s) {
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
