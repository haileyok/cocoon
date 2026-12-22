package repomodel

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"gitlab.com/yawning/secp256k1-voi/secec"
)

// Commit is a decoded v3 repo commit.
type Commit struct {
	DID, Rev string
	Data     CID
}

var lowS = &secec.ECDSAOptions{Encoding: secec.EncodingCompact, RejectMalleable: true}

// ParseCommit decodes a commit block, checks its structure and verifies its
// signature with key.
func ParseCommit(block []byte, key *secec.PublicKey) (*Commit, error) {
	v, err := DecodeCBOR(block)
	if err != nil {
		return nil, fmt.Errorf("commit: %w", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("commit is a %T", v)
	}
	c := &Commit{}
	var ok1, ok2, ok3 bool
	c.DID, ok1 = m["did"].(string)
	c.Rev, ok2 = m["rev"].(string)
	c.Data, ok3 = m["data"].(CID)
	sig, ok4 := m["sig"].([]byte)
	prev, ok5 := m["prev"]
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || prev != nil || m["version"] != int64(3) || len(m) != 6 {
		return nil, fmt.Errorf("malformed v3 commit: %v", m)
	}
	if !ValidTID(c.Rev) {
		return nil, fmt.Errorf("commit rev %q is not a TID", c.Rev)
	}
	delete(m, "sig")
	digest := sha256.Sum256(EncodeCBOR(m))
	if key == nil || !key.Verify(digest[:], sig, lowS) {
		return nil, fmt.Errorf("commit signature does not verify")
	}
	return c, nil
}

// SignCommit encodes a v3 commit signed with key, and its CID.
func SignCommit(did, rev string, data CID, key *secec.PrivateKey) (CID, []byte, error) {
	m := map[string]any{"did": did, "rev": rev, "data": data, "prev": nil, "version": 3}
	digest := sha256.Sum256(EncodeCBOR(m))
	sig, err := key.Sign(secec.RFC6979SHA256(), digest[:], &secec.ECDSAOptions{Encoding: secec.EncodingCompact})
	if err != nil {
		return "", nil, err
	}
	m["sig"] = sig
	b := EncodeCBOR(m)
	return SumCID(b), b, nil
}

const tidAlphabet = "234567abcdefghijklmnopqrstuvwxyz"

// ValidTID reports whether s is a TID: 13 sortable base32 characters, the
// first within the 64-bit range.
func ValidTID(s string) bool {
	if len(s) != 13 || s[0] > 'j' {
		return false
	}
	return strings.Trim(s, tidAlphabet) == ""
}

// TID encodes a microsecond timestamp and clock id.
func TID(micros uint64, clock uint64) string {
	v := micros<<10 | clock&1023
	var b [13]byte
	for i := len(b) - 1; i >= 0; i-- {
		b[i] = tidAlphabet[v&31]
		v >>= 5
	}
	return string(b[:])
}

// TIDMicros is a TID's timestamp.
func TIDMicros(s string) uint64 {
	var v uint64
	for i := range len(s) {
		v = v<<5 | uint64(strings.IndexByte(tidAlphabet, s[i]))
	}
	return v >> 10
}

// VerifyRepo checks blocks against the repo whose head commit is head: the
// commit is well formed and signed with key, the tree is canonical, and
// blocks holds exactly the commit, the tree's nodes and its records, each
// matching its CID. It returns the commit and the records.
func VerifyRepo(blocks Blocks, head CID, key *secec.PublicKey) (*Commit, map[string]CID, error) {
	commit, records, reachable, err := LoadRepo(blocks, head, key)
	if err != nil {
		return nil, nil, err
	}
	for c := range blocks {
		if !reachable[c] {
			return nil, nil, fmt.Errorf("block %s is not reachable from head %s", c, head)
		}
	}
	return commit, records, nil
}

func LoadRepo(blocks Blocks, head CID, key *secec.PublicKey) (*Commit, map[string]CID, map[CID]bool, error) {
	for c, data := range blocks {
		if !c.Matches(data) {
			return nil, nil, nil, fmt.Errorf("block %s does not match its CID", c)
		}
	}
	raw, ok := blocks[head]
	if !ok {
		return nil, nil, nil, fmt.Errorf("head commit %s is missing", head)
	}
	commit, err := ParseCommit(raw, key)
	if err != nil {
		return nil, nil, nil, err
	}
	records, reachable, err := LoadTree(blocks, commit.Data)
	if err != nil {
		return nil, nil, nil, err
	}
	reachable[head] = true
	for path, c := range records {
		if _, ok := blocks[c]; !ok {
			return nil, nil, nil, fmt.Errorf("record block %s of %s is missing", c, path)
		}
		reachable[c] = true
	}
	return commit, records, reachable, nil
}
