package cidutil

import (
	"errors"

	"github.com/jcalabro/atmos/cbor"
)

// Key is a CID as blob accounting uses it: its binary form (the blobs.cid
// column) and its text form as go-cid printed it (public_blob_refs.blob_cid,
// space_record_blobs.blob_cid and the S3 object key). Unlike cbor.CID it can
// hold a CID atmos cannot represent, such as a CIDv0 blob ref in a record an
// older cocoon stored, so those references keep being counted exactly.
// Keys are comparable and usable as map keys.
type Key struct {
	raw  string
	text string
}

// KeyOf is the key of an atmos CID.
func KeyOf(c cbor.CID) Key { return Key{raw: string(c.Bytes()), text: c.String()} }

// Bytes returns the binary CID.
func (k Key) Bytes() []byte { return []byte(k.raw) }

// String returns the CID's text form.
func (k Key) String() string { return k.text }

// IsZero reports whether k is the zero Key.
func (k Key) IsZero() bool { return k.raw == "" }

// CID returns the key as an atmos CID, if atmos can represent it.
func (k Key) CID() (cbor.CID, bool) {
	c, err := cbor.ParseCIDBytes([]byte(k.raw))
	return c, err == nil
}

// keyOf turns a parse result into a key: a supported CID, or a well-formed
// one atmos cannot represent.
func keyOf(c cbor.CID, err error) (Key, error) {
	if err == nil {
		return KeyOf(c), nil
	}
	var u *UnsupportedError
	if errors.As(err, &u) {
		return Key{raw: string(u.Raw), text: u.String()}, nil
	}
	return Key{}, err
}

// DecodeKey is Decode, keeping a well-formed CID atmos cannot represent.
func DecodeKey(s string) (Key, error) { return keyOf(Decode(s)) }

// ParseKey is Parse, keeping a well-formed CID atmos cannot represent.
func ParseKey(s string) (Key, error) { return keyOf(Parse(s)) }

// CastKey is Cast, keeping a well-formed CID atmos cannot represent.
func CastKey(b []byte) (Key, error) { return keyOf(Cast(b)) }
