package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// encodeCBOR writes a tree as DAG-CBOR: the inverse of decodeCBOR.
func encodeCBOR(v any) ([]byte, error) {
	switch v := v.(type) {
	case nil:
		return []byte{0xf6}, nil
	case bool:
		if v {
			return []byte{0xf5}, nil
		}
		return []byte{0xf4}, nil
	case json.Number:
		i, err := v.Int64()
		if err != nil {
			return nil, err
		}
		if i < 0 {
			return cborHead(1, uint64(-1-i)), nil
		}
		return cborHead(0, uint64(i)), nil
	case string:
		return append(cborHead(3, uint64(len(v))), v...), nil
	case []any:
		out := cborHead(4, uint64(len(v)))
		for _, x := range v {
			b, err := encodeCBOR(x)
			if err != nil {
				return nil, err
			}
			out = append(out, b...)
		}
		return out, nil
	case map[string]any:
		if s, ok := v["$bytes"].(string); ok && len(v) == 1 {
			b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
			return append(cborHead(2, uint64(len(b))), b...), err
		}
		if s, ok := v["$link"].(string); ok && len(v) == 1 {
			b, err := b32.DecodeString(strings.TrimPrefix(s, "b"))
			return append(append([]byte{0xd8, 42}, cborHead(2, uint64(len(b)+1))...), append([]byte{0}, b...)...), err
		}
		keys := sortedKeys(v)
		slices.SortStableFunc(keys, func(a, b string) int { return len(a) - len(b) })
		out := cborHead(5, uint64(len(v)))
		for _, k := range keys {
			kb, _ := encodeCBOR(k)
			vb, err := encodeCBOR(v[k])
			if err != nil {
				return nil, err
			}
			out = append(append(out, kb...), vb...)
		}
		return out, nil
	}
	return nil, fmt.Errorf("cannot encode %T", v)
}

func cborHead(major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return []byte{m | byte(n)}
	case n < 1<<8:
		return []byte{m | 24, byte(n)}
	case n < 1<<16:
		return binary.BigEndian.AppendUint16([]byte{m | 25}, uint16(n))
	case n < 1<<32:
		return binary.BigEndian.AppendUint32([]byte{m | 26}, uint32(n))
	}
	return binary.BigEndian.AppendUint64([]byte{m | 27}, n)
}
