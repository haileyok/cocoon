package cidutil

import (
	"bytes"
	"testing"
)

// A key read back from its text is the key: public_blob_refs stores the text,
// and a write looks up by it what the record it replaces named.
func TestKeyRoundTrip(t *testing.T) {
	digest := bytes.Repeat([]byte{0x5a}, 64)
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	for name, raw := range map[string][]byte{
		"v1 raw sha256":       cat([]byte{1, 0x55, 0x12, 32}, digest[:32]),
		"v1 dag-cbor sha256":  cat([]byte{1, 0x71, 0x12, 32}, digest[:32]),
		"v0":                  cat([]byte{0x12, 32}, digest[:32]),
		"v1 dag-pb sha256":    cat([]byte{1, 0x70, 0x12, 32}, digest[:32]),
		"v1 raw sha512":       cat([]byte{1, 0x55, 0x13, 64}, digest),
		"v1 raw identity":     cat([]byte{1, 0x55, 0x00, 4}, digest[:4]),
		"v1 raw short sha256": cat([]byte{1, 0x55, 0x12, 20}, digest[:20]),
		"v1 two-byte codec":   cat([]byte{1, 0x81, 0x02, 0x12, 32}, digest[:32]),
	} {
		key, err := CastKey(raw)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		back, err := DecodeKey(key.String())
		if err != nil || back != key || !bytes.Equal(back.Bytes(), raw) {
			t.Errorf("%s: %s is read back as %x, want %x: %v", name, key, back.Bytes(), raw, err)
		}
	}
}
