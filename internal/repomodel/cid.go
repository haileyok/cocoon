package repomodel

import (
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"strings"
)

// CID is the binary form of a CIDv1 with a SHA-256 hash.
type CID string

// The two codecs atproto uses.
const (
	CodecCBOR = 0x71
	CodecRaw  = 0x55
)

var cidBase32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// SumCID is the CID of a DAG-CBOR block.
func SumCID(block []byte) CID { return sumCID(CodecCBOR, block) }

// SumRawCID is the CID of a blob.
func SumRawCID(blob []byte) CID { return sumCID(CodecRaw, blob) }

func sumCID(codec byte, data []byte) CID {
	h := sha256.Sum256(data)
	return CID(append([]byte{1, codec, 0x12, 0x20}, h[:]...))
}

// CIDFromBytes checks and returns a binary CID.
func CIDFromBytes(b []byte) (CID, error) {
	if len(b) != 36 || b[0] != 1 || (b[1] != CodecCBOR && b[1] != CodecRaw) || b[2] != 0x12 || b[3] != 0x20 {
		return "", fmt.Errorf("not a CIDv1 with a sha-256 hash: %x", b)
	}
	return CID(b), nil
}

// ParseCID parses the base32 string form.
func ParseCID(s string) (CID, error) {
	rest, ok := strings.CutPrefix(s, "b")
	if !ok {
		return "", fmt.Errorf("CID %q is not base32", s)
	}
	b, err := cidBase32.DecodeString(rest)
	if err != nil {
		return "", fmt.Errorf("CID %q: %w", s, err)
	}
	return CIDFromBytes(b)
}

func (c CID) String() string {
	if c == "" {
		return "(none)"
	}
	return "b" + cidBase32.EncodeToString([]byte(c))
}

// Matches reports whether data hashes to c.
func (c CID) Matches(data []byte) bool {
	return len(c) == 36 && sumCID(c[1], data) == c
}
