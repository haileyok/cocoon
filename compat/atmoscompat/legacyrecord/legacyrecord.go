// Package legacyrecord is cocoon's record reader before Step 3 of the atmos
// migration, kept as the baseline for differential tests and the inspector.
// It decodes stored and imported record CBOR the way cocoon
// serves it: indigo atdata first, then a lenient go-ipld-cbor fallback for
// records earlier PDS versions wrote (for example with floats).
package legacyrecord

import (
	"encoding/base64"
	"fmt"
	"math"
	"reflect"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/ipfs/go-cid"
	cbor "github.com/ipfs/go-ipld-cbor"
)

// Unmarshal decodes an already-stored or imported DAG-CBOR record.
// New writes still reject floats via atdata.UnmarshalJSON per the AT Protocol
// data model, while existing repositories in the wild can carry finite IEEE 754
// floats written by earlier PDS versions.
func Unmarshal(b []byte) (map[string]any, error) {
	if out, err := atdata.UnmarshalCBOR(b); err == nil {
		return out, nil
	}
	if len(b) > atdata.MAX_CBOR_RECORD_SIZE {
		return nil, fmt.Errorf("exceeded max CBOR record size: %d", len(b))
	}
	var rawObj map[string]any
	if err := cbor.DecodeInto(b, &rawObj); err != nil {
		return nil, err
	}
	if rawObj == nil {
		return nil, fmt.Errorf("top-level datum was not an object")
	}
	out, err := parseRecordMap(rawObj)
	if err != nil {
		return nil, err
	}
	obj, ok := out.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("top-level datum was not an object")
	}
	return obj, nil
}

func parseRecordFloat(f float64) (any, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return nil, fmt.Errorf("number is not finite: %v", f)
	}
	// Match atdata by normalizing exact int64 float values to int64.
	const minInt64 = -0x1p63
	const maxInt64 = 0x1p63
	if f >= minInt64 && f < maxInt64 && f == float64(int64(f)) {
		return int64(f), nil
	}
	return f, nil
}

func parseRecordInt(v any) (int64, error) {
	switch n := v.(type) {
	case int:
		return int64(n), nil
	case int64:
		return n, nil
	case float64:
		const minInt64 = -0x1p63
		const maxInt64 = 0x1p63
		if !math.IsNaN(n) && !math.IsInf(n, 0) && n >= minInt64 && n < maxInt64 && n == float64(int64(n)) {
			return int64(n), nil
		}
		return 0, fmt.Errorf("number is not a safe integer: %f", n)
	default:
		return 0, fmt.Errorf("expected integer, got %s", reflect.TypeOf(v))
	}
}

func parseRecordAtom(atom any) (any, error) {
	switch v := atom.(type) {
	case nil:
		return nil, nil
	case bool:
		return v, nil
	case int64:
		return v, nil
	case int:
		return int64(v), nil
	case float64:
		return parseRecordFloat(v)
	case string:
		if len(v) > atdata.MAX_RECORD_STRING_LEN {
			return nil, fmt.Errorf("string too long: %d", len(v))
		}
		return v, nil
	case cid.Cid:
		return atdata.CIDLink(v), nil
	case []byte:
		return atdata.Bytes(v), nil
	case []any:
		return parseRecordArray(v)
	case map[string]any:
		return parseRecordMap(v)
	default:
		return nil, fmt.Errorf("unexpected type: %s", reflect.TypeOf(v))
	}
}

func parseRecordArray(l []any) ([]any, error) {
	if len(l) > atdata.MAX_CBOR_CONTAINER_LEN {
		return nil, fmt.Errorf("data array length too long: %d", len(l))
	}
	out := make([]any, len(l))
	for i, v := range l {
		p, err := parseRecordAtom(v)
		if err != nil {
			return nil, err
		}
		out[i] = p
	}
	return out, nil
}

func parseRecordMap(obj map[string]any) (any, error) {
	if len(obj) > atdata.MAX_CBOR_CONTAINER_LEN {
		return nil, fmt.Errorf("data object has too many fields: %d", len(obj))
	}
	if _, ok := obj["$link"]; ok {
		return parseRecordLink(obj)
	}
	if _, ok := obj["$bytes"]; ok {
		return parseRecordBytes(obj)
	}
	if typeVal, ok := obj["$type"]; ok {
		typeStr, ok := typeVal.(string)
		if !ok || len(typeStr) == 0 {
			return nil, fmt.Errorf("$type field must contain a non-empty string")
		}
		if typeStr == "blob" {
			return parseRecordBlob(obj)
		}
	}
	if len(obj) == 2 {
		if _, ok := obj["mimeType"]; ok {
			if _, ok := obj["cid"]; ok {
				return parseRecordLegacyBlob(obj)
			}
		}
	}
	out := make(map[string]any, len(obj))
	for k, val := range obj {
		if len(k) > atdata.MAX_OBJECT_KEY_LEN {
			return nil, fmt.Errorf("data object key too long: %d", len(k))
		}
		atom, err := parseRecordAtom(val)
		if err != nil {
			return nil, err
		}
		out[k] = atom
	}
	return out, nil
}

func parseRecordLink(obj map[string]any) (atdata.CIDLink, error) {
	var zero atdata.CIDLink
	if len(obj) != 1 {
		return zero, fmt.Errorf("$link objects must have a single field")
	}
	v, ok := obj["$link"].(string)
	if !ok {
		return zero, fmt.Errorf("$link field missing or not a string")
	}
	c, err := cid.Parse(v)
	if err != nil {
		return zero, fmt.Errorf("invalid $link CID: %w", err)
	}
	if !c.Defined() {
		return zero, fmt.Errorf("undefined (null) CID in $link")
	}
	return atdata.CIDLink(c), nil
}

func parseRecordBytes(obj map[string]any) (atdata.Bytes, error) {
	if len(obj) != 1 {
		return nil, fmt.Errorf("$bytes objects must have a single field")
	}
	v, ok := obj["$bytes"].(string)
	if !ok {
		return nil, fmt.Errorf("$bytes field missing or not a string")
	}
	b, err := base64.RawStdEncoding.DecodeString(v)
	if err != nil {
		return nil, fmt.Errorf("decoding $bytes value: %w", err)
	}
	return atdata.Bytes(b), nil
}

func parseRecordBlob(obj map[string]any) (atdata.Blob, error) {
	var zero atdata.Blob
	if len(obj) != 4 {
		return zero, fmt.Errorf("blobs expected to have 4 fields")
	}
	if obj["$type"] != "blob" {
		return zero, fmt.Errorf("blobs expected to have $type=blob")
	}
	size, err := parseRecordInt(obj["size"])
	if err != nil {
		return zero, fmt.Errorf("blob 'size': %w", err)
	}
	mimeType, ok := obj["mimeType"].(string)
	if !ok {
		return zero, fmt.Errorf("blob 'mimeType' missing or not a string")
	}
	rawRef, ok := obj["ref"]
	if !ok {
		return zero, fmt.Errorf("blob 'ref' missing")
	}
	var ref atdata.CIDLink
	switch v := rawRef.(type) {
	case map[string]any:
		cl, err := parseRecordLink(v)
		if err != nil {
			return zero, err
		}
		ref = cl
	case cid.Cid:
		if !v.Defined() {
			return zero, fmt.Errorf("undefined (null) CID in blob ref")
		}
		ref = atdata.CIDLink(v)
	case atdata.CIDLink:
		if !v.IsDefined() {
			return zero, fmt.Errorf("undefined (null) CID in blob ref")
		}
		ref = v
	default:
		return zero, fmt.Errorf("blob 'ref' unexpected type")
	}
	return atdata.Blob{
		Size:     size,
		MimeType: mimeType,
		Ref:      ref,
	}, nil
}

func parseRecordLegacyBlob(obj map[string]any) (atdata.Blob, error) {
	var zero atdata.Blob
	mimeType, ok := obj["mimeType"].(string)
	if !ok {
		return zero, fmt.Errorf("blob 'mimeType' missing or not a string")
	}
	cidVal, ok := obj["cid"]
	if !ok {
		return zero, fmt.Errorf("blob 'cid' missing")
	}
	c, err := cid.Parse(cidVal)
	if err != nil {
		return zero, fmt.Errorf("invalid CID: %w", err)
	}
	if !c.Defined() {
		return zero, fmt.Errorf("undefined (null) CID in legacy blob")
	}
	return atdata.Blob{
		Size:     -1,
		MimeType: mimeType,
		Ref:      atdata.CIDLink(c),
	}, nil
}
