package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"unicode/utf8"
)

// A DAG-CBOR decoder written for this tool, sharing no code with either
// server, so that a bug in a codec can't hide itself. It decodes into the
// JSON form of the data model ({"$link"} and {"$bytes"}) and reports
// encodings DAG-CBOR forbids instead of accepting them quietly.

type cborReader struct {
	b       []byte
	pos     int
	strict  []string // violations of canonical form
	maxKeys int
}

var errCBOR = errors.New("malformed cbor")

// decodeCBOR decodes one item and returns how many bytes it took.
func decodeCBOR(b []byte) (v any, n int, strict []string, err error) {
	r := &cborReader{b: b}
	v, err = r.item(0)
	return v, r.pos, r.strict, err
}

func (r *cborReader) bad(format string, args ...any) {
	r.strict = append(r.strict, fmt.Sprintf(format, args...))
}

func (r *cborReader) head() (major byte, arg uint64, info byte, err error) {
	if r.pos >= len(r.b) {
		return 0, 0, 0, fmt.Errorf("%w: truncated", errCBOR)
	}
	c := r.b[r.pos]
	r.pos++
	major, info = c>>5, c&31
	size := 0
	switch {
	case info < 24:
		return major, uint64(info), info, nil
	case info <= 27:
		size = 1 << (info - 24)
	default:
		return 0, 0, 0, fmt.Errorf("%w: indefinite length or reserved (0x%02x)", errCBOR, c)
	}
	if r.pos+size > len(r.b) {
		return 0, 0, 0, fmt.Errorf("%w: truncated", errCBOR)
	}
	var buf [8]byte
	copy(buf[8-size:], r.b[r.pos:r.pos+size])
	r.pos += size
	arg = binary.BigEndian.Uint64(buf[:])
	if major != 7 {
		if min := []uint64{24, 1 << 8, 1 << 16, 1 << 32}[info-24]; arg < min {
			r.bad("integer %d not minimally encoded", arg)
		}
	}
	return major, arg, info, nil
}

func (r *cborReader) take(n uint64) ([]byte, error) {
	if n > uint64(len(r.b)-r.pos) {
		return nil, fmt.Errorf("%w: truncated", errCBOR)
	}
	s := r.b[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return s, nil
}

func (r *cborReader) item(depth int) (any, error) {
	if depth > 256 {
		return nil, fmt.Errorf("%w: too deep", errCBOR)
	}
	major, arg, info, err := r.head()
	if err != nil {
		return nil, err
	}
	switch major {
	case 0:
		return json.Number(fmt.Sprint(arg)), nil
	case 1:
		if arg > math.MaxInt64 {
			return nil, fmt.Errorf("%w: negative integer out of range", errCBOR)
		}
		return json.Number(fmt.Sprint(-1 - int64(arg))), nil
	case 2:
		s, err := r.take(arg)
		if err != nil {
			return nil, err
		}
		return map[string]any{"$bytes": base64.RawStdEncoding.EncodeToString(s)}, nil
	case 3:
		s, err := r.take(arg)
		if err != nil {
			return nil, err
		}
		if !utf8.Valid(s) {
			r.bad("invalid utf-8 in a string")
		}
		return string(s), nil
	case 4:
		out := []any{}
		for range arg {
			v, err := r.item(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case 5:
		out := map[string]any{}
		var prev []byte
		for i := range arg {
			k, err := r.item(depth + 1)
			if err != nil {
				return nil, err
			}
			ks, ok := k.(string)
			if !ok {
				return nil, fmt.Errorf("%w: map key is not a string", errCBOR)
			}
			kb := []byte(ks)
			if i > 0 && (len(kb) < len(prev) || (len(kb) == len(prev) && bytes.Compare(kb, prev) <= 0)) {
				r.bad("map key %q out of order or repeated", ks)
			}
			prev = kb
			if out[ks], err = r.item(depth + 1); err != nil {
				return nil, err
			}
		}
		return out, nil
	case 6:
		if arg != 42 {
			return nil, fmt.Errorf("%w: tag %d", errCBOR, arg)
		}
		m, n, _, err := r.head()
		if err != nil {
			return nil, err
		}
		if m != 2 {
			return nil, fmt.Errorf("%w: link is not a byte string", errCBOR)
		}
		s, err := r.take(n)
		if err != nil {
			return nil, err
		}
		if len(s) == 0 || s[0] != 0 {
			return nil, fmt.Errorf("%w: link without the 0x00 prefix", errCBOR)
		}
		return map[string]any{"$link": cidString(s[1:])}, nil
	default:
		switch info {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22:
			return nil, nil
		case 25, 26:
			return nil, fmt.Errorf("%w: short float", errCBOR)
		case 27:
			f := math.Float64frombits(arg)
			b, err := json.Marshal(f)
			if err != nil {
				return nil, fmt.Errorf("%w: %v", errCBOR, err)
			}
			return map[string]any{"$float": string(b)}, nil
		}
		return nil, fmt.Errorf("%w: simple value %d", errCBOR, info)
	}
}
