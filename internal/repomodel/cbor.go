package repomodel

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"unicode/utf8"
)

// The DAG-CBOR value types: nil, bool, int64, []byte, string, CID, []any and
// map[string]any. Floats are refused: no atproto record or event holds one.

// EncodeCBOR returns v's canonical DAG-CBOR encoding.
func EncodeCBOR(v any) []byte {
	var b bytes.Buffer
	encodeCBOR(&b, v)
	return b.Bytes()
}

func cborHead(b *bytes.Buffer, major byte, n uint64) {
	major <<= 5
	switch {
	case n < 24:
		b.WriteByte(major | byte(n))
	case n < 1<<8:
		b.Write([]byte{major | 24, byte(n)})
	case n < 1<<16:
		b.WriteByte(major | 25)
		_ = binary.Write(b, binary.BigEndian, uint16(n))
	case n < 1<<32:
		b.WriteByte(major | 26)
		_ = binary.Write(b, binary.BigEndian, uint32(n))
	default:
		b.WriteByte(major | 27)
		_ = binary.Write(b, binary.BigEndian, n)
	}
}

func encodeCBOR(b *bytes.Buffer, v any) {
	switch v := v.(type) {
	case nil:
		b.WriteByte(0xf6)
	case bool:
		if v {
			b.WriteByte(0xf5)
		} else {
			b.WriteByte(0xf4)
		}
	case int:
		encodeCBOR(b, int64(v))
	case int64:
		if v >= 0 {
			cborHead(b, 0, uint64(v))
		} else {
			cborHead(b, 1, uint64(-1-v))
		}
	case []byte:
		cborHead(b, 2, uint64(len(v)))
		b.Write(v)
	case string:
		cborHead(b, 3, uint64(len(v)))
		b.WriteString(v)
	case []any:
		cborHead(b, 4, uint64(len(v)))
		for _, e := range v {
			encodeCBOR(b, e)
		}
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return cborKeyLess(keys[i], keys[j]) })
		cborHead(b, 5, uint64(len(v)))
		for _, k := range keys {
			encodeCBOR(b, k)
			encodeCBOR(b, v[k])
		}
	case CID:
		b.Write([]byte{0xd8, 42})
		cborHead(b, 2, uint64(len(v)+1))
		b.WriteByte(0)
		b.WriteString(string(v))
	default:
		panic(fmt.Sprintf("repomodel: cannot encode %T", v))
	}
}

// cborKeyLess is the map key order: shorter first, then bytewise.
func cborKeyLess(a, b string) bool {
	if len(a) != len(b) {
		return len(a) < len(b)
	}
	return a < b
}

// DecodeCBOR decodes exactly one canonical DAG-CBOR value from data.
func DecodeCBOR(data []byte) (any, error) {
	v, rest, err := decodeCBOR(data)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%d bytes after the CBOR value", len(rest))
	}
	return v, nil
}

// DecodeCBORPrefix decodes one value and returns what follows it.
func DecodeCBORPrefix(data []byte) (any, []byte, error) { return decodeCBOR(data) }

var errShortCBOR = errors.New("truncated CBOR")

func decodeCBORHead(d []byte) (major byte, n uint64, rest []byte, err error) {
	if len(d) == 0 {
		return 0, 0, nil, errShortCBOR
	}
	major, info := d[0]>>5, d[0]&31
	d = d[1:]
	if info < 24 {
		return major, uint64(info), d, nil
	}
	if info > 27 {
		return 0, 0, nil, fmt.Errorf("CBOR additional info %d", info)
	}
	size := 1 << (info - 24)
	if len(d) < size {
		return 0, 0, nil, errShortCBOR
	}
	for _, c := range d[:size] {
		n = n<<8 | uint64(c)
	}
	if major != 7 {
		if least := map[int]uint64{1: 24, 2: 1 << 8, 4: 1 << 16, 8: 1 << 32}[size]; n < least {
			return 0, 0, nil, fmt.Errorf("CBOR length %d is not minimally encoded", n)
		}
	}
	return major, n, d[size:], nil
}

func decodeCBOR(d []byte) (any, []byte, error) {
	if len(d) > 0 {
		switch d[0] {
		case 0xf4:
			return false, d[1:], nil
		case 0xf5:
			return true, d[1:], nil
		case 0xf6:
			return nil, d[1:], nil
		}
	}
	major, n, d, err := decodeCBORHead(d)
	if err != nil {
		return nil, nil, err
	}
	switch major {
	case 0, 1:
		if n > 1<<63-1 {
			return nil, nil, fmt.Errorf("CBOR integer out of range")
		}
		if major == 1 {
			return -1 - int64(n), d, nil
		}
		return int64(n), d, nil
	case 2, 3:
		if n > uint64(len(d)) {
			return nil, nil, errShortCBOR
		}
		if major == 2 {
			return bytes.Clone(d[:n]), d[n:], nil
		}
		if !utf8.Valid(d[:n]) {
			return nil, nil, fmt.Errorf("CBOR text is not UTF-8")
		}
		return string(d[:n]), d[n:], nil
	case 4:
		out := []any{}
		for range n {
			var v any
			if v, d, err = decodeCBOR(d); err != nil {
				return nil, nil, err
			}
			out = append(out, v)
		}
		return out, d, nil
	case 5:
		out := map[string]any{}
		last := ""
		for i := range n {
			var k, v any
			if k, d, err = decodeCBOR(d); err != nil {
				return nil, nil, err
			}
			key, ok := k.(string)
			if !ok {
				return nil, nil, fmt.Errorf("CBOR map key is a %T", k)
			}
			if i > 0 && !cborKeyLess(last, key) {
				return nil, nil, fmt.Errorf("CBOR map key %q after %q", key, last)
			}
			last = key
			if v, d, err = decodeCBOR(d); err != nil {
				return nil, nil, err
			}
			out[key] = v
		}
		return out, d, nil
	case 6:
		if n != 42 {
			return nil, nil, fmt.Errorf("CBOR tag %d", n)
		}
		v, rest, err := decodeCBOR(d)
		if err != nil {
			return nil, nil, err
		}
		raw, ok := v.([]byte)
		if !ok || len(raw) == 0 || raw[0] != 0 {
			return nil, nil, fmt.Errorf("malformed CID link")
		}
		c, err := CIDFromBytes(raw[1:])
		return c, rest, err
	}
	return nil, nil, fmt.Errorf("CBOR major type %d value %d", major, n)
}
