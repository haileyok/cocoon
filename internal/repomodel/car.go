package repomodel

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// Block is one CAR section.
type Block struct {
	CID  CID
	Data []byte
}

// CAR is a parsed CARv1 file.
type CAR struct {
	Roots  []CID
	Blocks []Block
}

// ParseCAR parses a CARv1 file, checking every block's hash and that none is
// listed twice.
func ParseCAR(data []byte) (*CAR, error) {
	section := func() ([]byte, error) {
		n, w := binary.Uvarint(data)
		if w <= 0 || n == 0 || n > uint64(len(data)-w) {
			return nil, fmt.Errorf("bad CAR section length")
		}
		s := data[w : w+int(n)]
		data = data[w+int(n):]
		return s, nil
	}
	head, err := section()
	if err != nil {
		return nil, err
	}
	v, err := DecodeCBOR(head)
	if err != nil {
		return nil, fmt.Errorf("CAR header: %w", err)
	}
	h, ok := v.(map[string]any)
	if !ok || h["version"] != int64(1) {
		return nil, fmt.Errorf("CAR header %v is not version 1", v)
	}
	roots, ok := h["roots"].([]any)
	if !ok {
		return nil, fmt.Errorf("CAR header has no roots")
	}
	car := &CAR{}
	for _, r := range roots {
		c, ok := r.(CID)
		if !ok {
			return nil, fmt.Errorf("CAR root is a %T", r)
		}
		car.Roots = append(car.Roots, c)
	}
	seen := map[CID]bool{}
	for len(data) > 0 {
		s, err := section()
		if err != nil {
			return nil, err
		}
		if len(s) < 36 {
			return nil, fmt.Errorf("CAR section of %d bytes", len(s))
		}
		c, err := CIDFromBytes(s[:36])
		if err != nil {
			return nil, err
		}
		if !c.Matches(s[36:]) {
			return nil, fmt.Errorf("CAR block %s does not match its CID", c)
		}
		if seen[c] {
			return nil, fmt.Errorf("CAR block %s is listed twice", c)
		}
		seen[c] = true
		car.Blocks = append(car.Blocks, Block{c, bytes.Clone(s[36:])})
	}
	return car, nil
}

// Map returns the blocks by CID.
func (c *CAR) Map() Blocks {
	m := Blocks{}
	for _, b := range c.Blocks {
		m[b.CID] = b.Data
	}
	return m
}

// WriteCAR encodes a CARv1 file.
func WriteCAR(roots []CID, blocks []Block) []byte {
	var out bytes.Buffer
	section := func(parts ...[]byte) {
		n := 0
		for _, p := range parts {
			n += len(p)
		}
		out.Write(binary.AppendUvarint(nil, uint64(n)))
		for _, p := range parts {
			out.Write(p)
		}
	}
	rs := []any{}
	for _, r := range roots {
		rs = append(rs, r)
	}
	section(EncodeCBOR(map[string]any{"roots": rs, "version": 1}))
	for _, b := range blocks {
		section([]byte(b.CID), b.Data)
	}
	return out.Bytes()
}
