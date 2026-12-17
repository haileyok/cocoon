package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
)

var b32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

func cidString(raw []byte) string { return "b" + b32.EncodeToString(raw) }

// splitCID returns the length of the CIDv1 at the start of b, its codec and
// its sha-256 digest.
func splitCID(b []byte) (n int, codec uint64, digest []byte, err error) {
	var vals [4]uint64 // version, codec, hash function, digest length
	for i := range vals {
		v, w := binary.Uvarint(b[n:])
		if w <= 0 {
			return 0, 0, nil, fmt.Errorf("bad cid varint")
		}
		vals[i], n = v, n+w
	}
	if vals[0] != 1 || vals[2] != 0x12 || vals[3] != 32 || len(b) < n+32 {
		return 0, 0, nil, fmt.Errorf("unexpected cid %v", vals)
	}
	return n + 32, vals[1], b[n : n+32], nil
}

// decodeCAR turns a CAR into a tree: its header, its blocks by the part they
// play (commit, tree node, record), and the order they came in. Naming blocks
// by role keeps one misplaced block from making every later one differ.
// Problems become part of the tree.
//
// Keys decide the shape of a repo's tree. With random set, the repo holds a
// key its server made up, so the tree's nodes are left out.
func decodeCAR(b []byte, random bool, verifyCommit func(commit map[string]any, unsigned []byte) string) any {
	out := map[string]any{"$car": true}
	hlen, w := binary.Uvarint(b)
	if w <= 0 || uint64(len(b)-w) < hlen {
		return map[string]any{"$car": "unreadable header", "bytes": len(b)}
	}
	hdr, _, strict, err := decodeCBOR(b[w : w+int(hlen)])
	if err != nil {
		return map[string]any{"$car": "bad header: " + err.Error()}
	}
	out["header"] = hdr
	if len(strict) > 0 {
		out["headerNotCanonical"] = toAny(strict)
	}
	b = b[w+int(hlen):]
	var blocks []map[string]any
	seen := map[string]bool{}
	paths := map[string]string{} // record cid -> the lowest path that links to it
	for len(b) > 0 {
		blen, w := binary.Uvarint(b)
		if w <= 0 || uint64(len(b)-w) < blen {
			out["problem"] = "truncated block"
			break
		}
		sec := b[w : w+int(blen)]
		b = b[w+int(blen):]
		n, codec, digest, err := splitCID(sec)
		if err != nil {
			out["problem"] = err.Error()
			break
		}
		data := sec[n:]
		blk := map[string]any{"cid": cidString(sec[:n])}
		if sum := sha256.Sum256(data); !bytes.Equal(sum[:], digest) {
			blk["problem"] = "content does not match its cid"
		}
		if seen[cidString(sec[:n])] {
			blk["repeated"] = true
		}
		seen[cidString(sec[:n])] = true
		if codec == 0x71 {
			v, used, strict, err := decodeCBOR(data)
			switch {
			case err != nil:
				blk["problem"] = err.Error()
			case used != len(data):
				blk["problem"] = fmt.Sprintf("%d bytes after the block's content", len(data)-used)
			}
			if len(strict) > 0 {
				blk["notCanonical"] = toAny(strict)
			}
			blk["value"], blk["kind"] = v, "record"
			if m, ok := v.(map[string]any); ok {
				if _, isCommit := m["sig"]; isCommit && m["data"] != nil {
					blk["kind"] = "commit"
					blk["sig"] = verifyCommit(m, data)
					m["sig"] = "<sig>"
				} else if _, isNode := m["e"].([]any); isNode {
					if _, hasL := m["l"]; hasL && len(m) == 2 {
						blk["kind"] = "mst"
						expandNode(m, paths)
					}
				}
			}
		} else {
			blk["kind"] = fmt.Sprintf("codec 0x%x", codec)
			blk["size"] = len(data)
		}
		blocks = append(blocks, blk)
	}
	byRole, order := map[string]any{}, []string{}
	if random {
		paths = nil // which path names a record depends on the tree too
	}
	// Blocks of one role are numbered by CID, so that their names don't depend
	// on their order.
	names := make([]string, len(blocks))
	byCID := make([]int, len(blocks))
	for i := range byCID {
		byCID[i] = i
	}
	slices.SortFunc(byCID, func(a, b int) int {
		return strings.Compare(blocks[a]["cid"].(string), blocks[b]["cid"].(string))
	})
	for _, i := range byCID {
		blk := blocks[i]
		if random && blk["kind"] == "mst" {
			out["tree"] = "(not compared: a key the server chose shapes it)"
			continue
		}
		role := blockRole(blk, paths)
		for base, n := role, 2; byRole[role] != nil; n++ {
			role = fmt.Sprintf("%s #%d", base, n)
		}
		byRole[role], names[i] = blk, role
	}
	for _, name := range names {
		if name != "" {
			order = append(order, name)
		}
	}
	out["blocks"], out["order"] = byRole, strings.Join(order, ", ")
	return out
}

func blockRole(blk map[string]any, paths map[string]string) string {
	kind, _ := blk["kind"].(string)
	switch kind {
	case "commit":
		return kind
	case "mst":
		es, _ := blk["value"].(map[string]any)["e"].([]any)
		if len(es) == 0 {
			return "node without entries"
		}
		e, _ := es[0].(map[string]any)
		return fmt.Sprintf("node from %v", e["k"])
	}
	cid := blk["cid"].(string)
	if p := paths[cid]; p != "" {
		return "record " + p
	}
	return "block " + cid
}

// expandNode replaces an MST node's compressed keys with the full keys, and
// notes which path each record is at.
func expandNode(m map[string]any, paths map[string]string) {
	prev := ""
	for _, e := range m["e"].([]any) {
		e, ok := e.(map[string]any)
		if !ok {
			return
		}
		k, _ := e["k"].(map[string]any)
		s, _ := k["$bytes"].(string)
		suffix, err := base64.RawStdEncoding.DecodeString(s)
		p := atoi(e["p"])
		if err != nil || p < 0 || p > len(prev) {
			e["problem"] = "bad key"
			return
		}
		// What the prefix length should be is checked by comparing trees.
		prev = prev[:p] + string(suffix)
		e["k"] = prev
		if v, ok := e["v"].(map[string]any); ok {
			if c, ok := v["$link"].(string); ok && (paths[c] == "" || prev < paths[c]) {
				paths[c] = prev
			}
		}
	}
}

func toAny(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}
