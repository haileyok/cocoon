package main

import (
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf8"
)

// decodeSTAR turns a STAR archive (https://dasl.ing/star.html), as spaces
// export them, into a tree: metadata, pairs and their order.
func decodeSTAR(b []byte) any {
	out := map[string]any{"$star": true}
	bad := func(f string, a ...any) any { out["problem"] = fmt.Sprintf(f, a...); return out }
	if !strings.HasPrefix(string(b), "*l\x01\x00") {
		return bad("wrong magic")
	}
	b = b[4:]
	frame := func() ([]byte, bool) {
		n, w := binary.Uvarint(b)
		if w <= 0 || uint64(len(b)-w) < n {
			return nil, false
		}
		f := b[w : w+int(n)]
		b = b[w+int(n):]
		return f, true
	}
	value := func(raw []byte) any {
		v, n, strict, err := decodeCBOR(raw)
		if err != nil || n != len(raw) || len(strict) > 0 {
			return map[string]any{"value": v, "problem": fmt.Sprint(err, strict, len(raw)-n)}
		}
		return v
	}
	meta, ok := frame()
	if !ok {
		return bad("truncated metadata")
	}
	out["meta"] = value(meta)
	pairs, order := map[string]any{}, []string{}
	for {
		if len(b) == 0 {
			return bad("no end marker")
		}
		ctl := b[0]
		b = b[1:]
		if ctl == 0 {
			break
		}
		if ctl != 1 {
			return bad("control byte %d", ctl)
		}
		k, ok1 := frame()
		v, ok2 := frame()
		if !ok1 || !ok2 {
			return bad("truncated pair")
		}
		key := string(k)
		if !utf8.Valid(k) {
			key = fmt.Sprintf("0x%x", k)
		}
		pairs[key] = value(v)
		order = append(order, key)
	}
	if len(b) > 0 {
		out["problem"] = fmt.Sprintf("%d bytes after the end", len(b))
	}
	out["pairs"], out["order"] = pairs, strings.Join(order, ", ")
	return out
}
