package lexdata

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/haileyok/cocoon/internal/cidutil"
)

// LegacyBlobRefs finds the blob references in a stored record that the
// strict decoders refuse: one written by an older cocoon (a CIDv0 or other
// link indigo accepted from a client, or an encoding the old import fallback
// accepted: unsorted keys, non-minimal integers, float16/32, indefinite
// lengths, undefined). It is for blob accounting only, so such a record's
// blobs keep being counted; it never makes a record readable.
//
// It reports what indigo atdata.ExtractBlobs reported for the old reader's
// output: {$type: blob} objects with exactly four fields and a link ref, and
// legacy {cid, mimeType} objects, but not inside $link or $bytes objects.
// Input that is not well-formed CBOR is an error, as is a ref that is not a
// well-formed CID. A well-formed CID atmos cannot represent (a CIDv0, another
// codec or hash) comes back as a cidutil.Key like any other, so the record's
// blobs are counted exactly as the old reader counted them.
func LegacyBlobRefs(b []byte) ([]cidutil.Key, error) {
	if len(b) > MaxCBORRecordSize {
		return nil, fmt.Errorf("exceeded max CBOR record size: %d", len(b))
	}
	w := &walker{b: b}
	v, err := w.value(0)
	if err != nil {
		return nil, err
	}
	// The old reader decoded into a map: anything else at the top level was
	// an error there (a null was an empty map).
	if _, ok := v.(map[string]any); !ok && v != nil {
		return nil, errors.New("top-level datum was not an object")
	}
	// Trailing bytes are ignored: the old go-ipld-cbor reader ignored them.
	var out []cidutil.Key
	if err := legacyBlobs(v, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// scalar stands for a number, boolean or simple value: blob refs never live
// in one, but it is not a null.
type scalar struct{}

// rawLink is a tag-42 link, kept as bytes so any CID version parses.
type rawLink []byte

func legacyBlobs(v any, out *[]cidutil.Key) error {
	switch x := v.(type) {
	case []any:
		for _, e := range x {
			if err := legacyBlobs(e, out); err != nil {
				return err
			}
		}
	case map[string]any:
		if _, ok := x["$link"]; ok {
			return nil
		}
		if _, ok := x["$bytes"]; ok {
			return nil
		}
		if x["$type"] == "blob" {
			if len(x) != 4 {
				return errors.New("blobs expected to have 4 fields")
			}
			switch ref := x["ref"].(type) {
			case rawLink:
				c, err := castLink(ref)
				if err != nil {
					return err
				}
				*out = append(*out, c)
			case map[string]any:
				s, ok := ref["$link"].(string)
				if !ok || len(ref) != 1 {
					return errors.New("blob 'ref' is not a link")
				}
				c, err := cidutil.ParseKey(s)
				if err != nil {
					return err
				}
				*out = append(*out, c)
			default:
				return errors.New("blob 'ref' unexpected type")
			}
			return nil
		}
		if len(x) == 2 {
			if _, ok := x["mimeType"]; ok {
				if raw, ok := x["cid"]; ok {
					// The old reader passed this value to cid.Parse, which
					// takes a string, a link or raw CID bytes.
					var c cidutil.Key
					var err error
					switch v := raw.(type) {
					case string:
						c, err = cidutil.ParseKey(v)
					case rawLink:
						c, err = castLink(v)
					case []byte:
						c, err = cidutil.CastKey(v)
					default:
						err = errors.New("legacy blob 'cid' unexpected type")
					}
					if err != nil {
						return err
					}
					if _, ok := x["mimeType"].(string); !ok {
						return errors.New("blob 'mimeType' missing or not a string")
					}
					*out = append(*out, c)
					return nil
				}
			}
		}
		for _, e := range x {
			if err := legacyBlobs(e, out); err != nil {
				return err
			}
		}
	}
	return nil
}

func castLink(b rawLink) (cidutil.Key, error) {
	if len(b) == 0 || b[0] != 0 {
		return cidutil.Key{}, errors.New("link without the 0x00 multibase prefix")
	}
	return cidutil.CastKey(b[1:])
}

// walker is a permissive CBOR reader over a byte slice: every length is
// checked against the bytes left, and nesting is bounded.
type walker struct {
	b   []byte
	pos int
}

var errShort = errors.New("unexpected end of CBOR")

// maxLegacyDepth only guards the stack. The old reader had no limit, and
// encoding/json lets a client write up to 10000 levels, so stay above that.
const maxLegacyDepth = 1 << 14

func (w *walker) byte() (byte, error) {
	if w.pos >= len(w.b) {
		return 0, errShort
	}
	c := w.b[w.pos]
	w.pos++
	return c, nil
}

func (w *walker) take(n uint64) ([]byte, error) {
	if n > uint64(len(w.b)-w.pos) {
		return nil, errShort
	}
	s := w.b[w.pos : w.pos+int(n)]
	w.pos += int(n)
	return s, nil
}

// arg reads the argument for additional info ai; indefinite is ai == 31.
func (w *walker) arg(ai byte) (uint64, error) {
	switch {
	case ai < 24:
		return uint64(ai), nil
	case ai == 24:
		c, err := w.byte()
		return uint64(c), err
	case ai == 25:
		s, err := w.take(2)
		if err != nil {
			return 0, err
		}
		return uint64(binary.BigEndian.Uint16(s)), nil
	case ai == 26:
		s, err := w.take(4)
		if err != nil {
			return 0, err
		}
		return uint64(binary.BigEndian.Uint32(s)), nil
	case ai == 27:
		s, err := w.take(8)
		if err != nil {
			return 0, err
		}
		return binary.BigEndian.Uint64(s), nil
	}
	return 0, fmt.Errorf("invalid CBOR additional info %d", ai)
}

const breakByte = 0xff

func (w *walker) atBreak() bool { return w.pos < len(w.b) && w.b[w.pos] == breakByte }

func (w *walker) value(depth int) (any, error) {
	if depth > maxLegacyDepth {
		return nil, errors.New("CBOR nesting too deep")
	}
	ib, err := w.byte()
	if err != nil {
		return nil, err
	}
	major, ai := ib>>5, ib&0x1f
	if ai == 31 {
		return w.indefinite(major, depth)
	}
	switch major {
	case 0, 1:
		_, err := w.arg(ai)
		return scalar{}, err
	case 2, 3:
		n, err := w.arg(ai)
		if err != nil {
			return nil, err
		}
		s, err := w.take(n)
		if err != nil {
			return nil, err
		}
		if major == 3 {
			return string(s), nil
		}
		return s, nil
	case 4:
		n, err := w.arg(ai)
		if err != nil {
			return nil, err
		}
		if n > uint64(len(w.b)-w.pos) {
			return nil, errShort
		}
		out := make([]any, 0, min(n, 64))
		for range n {
			v, err := w.value(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case 5:
		n, err := w.arg(ai)
		if err != nil {
			return nil, err
		}
		if n > uint64(len(w.b)-w.pos)/2 {
			return nil, errShort
		}
		out := make(map[string]any, min(n, 64))
		for range n {
			if err := w.entry(out, depth); err != nil {
				return nil, err
			}
		}
		return out, nil
	case 6:
		tag, err := w.arg(ai)
		if err != nil {
			return nil, err
		}
		v, err := w.value(depth + 1)
		if err != nil {
			return nil, err
		}
		if tag == 42 {
			b, ok := v.([]byte)
			if !ok {
				return nil, errors.New("tag 42 on a non-byte-string")
			}
			return rawLink(b), nil
		}
		return v, nil
	case 7:
		switch {
		case ai == 22 || ai == 23:
			return nil, nil // null, undefined (the old reader read both as nil)
		case ai < 24:
			return scalar{}, nil // false, true, other simple values
		case ai == 24:
			_, err := w.take(1)
			return scalar{}, err
		case ai == 25 || ai == 26 || ai == 27:
			s, err := w.take(1 << (ai - 24))
			if err != nil {
				return nil, err
			}
			if ai == 27 {
				return math.Float64frombits(binary.BigEndian.Uint64(s)), nil
			}
			return scalar{}, nil
		}
	}
	return nil, fmt.Errorf("invalid CBOR initial byte 0x%02x", ib)
}

func (w *walker) entry(out map[string]any, depth int) error {
	k, err := w.value(depth + 1)
	if err != nil {
		return err
	}
	ks, ok := k.(string)
	if !ok {
		return errors.New("non-string map key")
	}
	v, err := w.value(depth + 1)
	if err != nil {
		return err
	}
	out[ks] = v
	return nil
}

func (w *walker) indefinite(major byte, depth int) (any, error) {
	switch major {
	case 2, 3:
		var buf []byte
		for !w.atBreak() {
			ib, err := w.byte()
			if err != nil {
				return nil, err
			}
			if ib>>5 != major || ib&0x1f == 31 {
				return nil, errors.New("bad indefinite-length string chunk")
			}
			n, err := w.arg(ib & 0x1f)
			if err != nil {
				return nil, err
			}
			s, err := w.take(n)
			if err != nil {
				return nil, err
			}
			buf = append(buf, s...)
		}
		w.pos++
		if major == 3 {
			return string(buf), nil
		}
		return buf, nil
	case 4:
		var out []any
		for !w.atBreak() {
			v, err := w.value(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		w.pos++
		return out, nil
	case 5:
		out := map[string]any{}
		for !w.atBreak() {
			if err := w.entry(out, depth); err != nil {
				return nil, err
			}
		}
		w.pos++
		return out, nil
	}
	return nil, errors.New("indefinite length on a type that has none")
}
