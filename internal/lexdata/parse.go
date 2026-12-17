package lexdata

import (
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"reflect"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/jcalabro/atmos/cbor"
)

var (
	errUndefinedLink = errors.New("tried to marshal nil or undefined cid-link")
	errNilBytes      = errors.New("tried to marshal nil $bytes")
)

// floatPolicy says what a non-integral number does.
type floatPolicy int

const (
	// strictFloats: integral float64 becomes int64, anything else is an
	// error (atdata's parseFloat, including its message).
	strictFloats floatPolicy = iota
	// storedFloats: finite float64 is kept (integral values in int64 range
	// become int64); NaN and infinities are errors.
	storedFloats
	// jsonFloats is strictFloats for numbers read from JSON, and also refuses
	// integers a float64 cannot hold exactly: they have already been rounded.
	jsonFloats
)

const (
	minInt64Float = -0x1p63
	maxInt64Float = 0x1p63
	// maxSafeInteger is JavaScript's Number.MAX_SAFE_INTEGER.
	maxSafeInteger = 1<<53 - 1
)

func (p floatPolicy) number(f float64) (any, error) {
	if p == jsonFloats && !(math.Abs(f) <= maxSafeInteger) {
		return nil, fmt.Errorf("number is not a safe integer: %f", f)
	}
	if p != storedFloats {
		if f != float64(int64(f)) {
			return nil, fmt.Errorf("number is not a safe integer: %f", f)
		}
		return int64(f), nil
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return nil, fmt.Errorf("number is not finite: %v", f)
	}
	if f >= minInt64Float && f < maxInt64Float && f == float64(int64(f)) {
		return int64(f), nil
	}
	return f, nil
}

func (p floatPolicy) integer(v any) (int64, error) {
	switch n := v.(type) {
	case int:
		return int64(n), nil
	case int64:
		return n, nil
	case float64:
		if p == jsonFloats && !(math.Abs(n) <= maxSafeInteger) {
			return 0, fmt.Errorf("number is not a safe integer: %f", n)
		}
		if p != storedFloats {
			if n != float64(int64(n)) {
				return 0, fmt.Errorf("number is not a safe integer: %f", n)
			}
			return int64(n), nil
		}
		if !math.IsNaN(n) && !math.IsInf(n, 0) && n >= minInt64Float && n < maxInt64Float && n == float64(int64(n)) {
			return int64(n), nil
		}
		return 0, fmt.Errorf("number is not a safe integer: %f", n)
	default:
		return 0, fmt.Errorf("blob 'size' missing or not a number")
	}
}

func (p floatPolicy) atom(atom any) (any, error) {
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
		return p.number(v)
	case string:
		if len(v) > MaxRecordStringLen {
			return nil, fmt.Errorf("string too long: %d", len(v))
		}
		return v, nil
	case cbor.CID:
		return CIDLink(v), nil
	case []byte:
		return Bytes(v), nil
	case []any:
		return p.array(v)
	case map[string]any:
		return p.object(v)
	default:
		return nil, fmt.Errorf("unexpected type: %s", reflect.TypeOf(v))
	}
}

func (p floatPolicy) array(l []any) ([]any, error) {
	if len(l) > MaxCBORContainerLen {
		return nil, fmt.Errorf("data array length too long: %d", len(l))
	}
	out := make([]any, len(l))
	for i, v := range l {
		a, err := p.atom(v)
		if err != nil {
			return nil, err
		}
		out[i] = a
	}
	return out, nil
}

func (p floatPolicy) object(obj map[string]any) (any, error) {
	if len(obj) > MaxCBORContainerLen {
		return nil, fmt.Errorf("data object has too many fields: %d", len(obj))
	}
	if _, ok := obj["$link"]; ok {
		return parseLink(obj)
	}
	if _, ok := obj["$bytes"]; ok {
		return parseBytes(obj)
	}
	if typeVal, ok := obj["$type"]; ok {
		typeStr, ok := typeVal.(string)
		if !ok || len(typeStr) == 0 {
			return nil, fmt.Errorf("$type field must contain a non-empty string")
		}
		if typeStr == "blob" {
			return p.blob(obj)
		}
	}
	if len(obj) == 2 {
		if _, ok := obj["mimeType"]; ok {
			if _, ok := obj["cid"]; ok {
				b, err := parseLegacyBlob(obj)
				if err == nil || p != storedFloats || cidutil.IsUnsupported(err) {
					return b, err
				}
				// Not a CID, or not a media type: an ordinary object that
				// happens to have these two keys.
			}
		}
	}
	out := make(map[string]any, len(obj))
	for k, val := range obj {
		if len(k) > MaxObjectKeyLen {
			return nil, fmt.Errorf("data object key too long: %d", len(k))
		}
		a, err := p.atom(val)
		if err != nil {
			return nil, err
		}
		out[k] = a
	}
	return out, nil
}

func (p floatPolicy) topLevel(obj map[string]any) (map[string]any, error) {
	// A JSON or CBOR null decodes to a nil map, which atdata accepts as an
	// empty object; keep that.
	out, err := p.object(obj)
	if err != nil {
		return nil, err
	}
	m, ok := out.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("top-level datum was not an object")
	}
	return m, nil
}

func parseLink(obj map[string]any) (CIDLink, error) {
	var zero CIDLink
	if len(obj) != 1 {
		return zero, fmt.Errorf("$link objects must have a single field")
	}
	v, ok := obj["$link"].(string)
	if !ok {
		return zero, fmt.Errorf("$link field missing or not a string")
	}
	c, err := cidutil.Parse(v)
	if err != nil {
		if cidutil.IsUnsupported(err) {
			return zero, unsupportedCID(err)
		}
		return zero, fmt.Errorf("invalid $link CID: %w", err)
	}
	return CIDLink(c), nil
}

func parseBytes(obj map[string]any) (Bytes, error) {
	if len(obj) != 1 {
		return nil, fmt.Errorf("$bytes objects must have a single field")
	}
	v, ok := obj["$bytes"].(string)
	if !ok {
		return nil, fmt.Errorf("$bytes field missing or not a string")
	}
	b, err := base64.RawStdEncoding.DecodeString(v)
	if err != nil {
		return nil, fmt.Errorf("decoding $byte value: %w", err)
	}
	return Bytes(b), nil
}

func (p floatPolicy) blob(obj map[string]any) (Blob, error) {
	var zero Blob
	if len(obj) != 4 {
		return zero, fmt.Errorf("blobs expected to have 4 fields")
	}
	size, err := p.integer(obj["size"])
	if err != nil {
		return zero, err
	}
	mimeType, ok := obj["mimeType"].(string)
	if !ok {
		return zero, fmt.Errorf("blob 'mimeType' missing or not a string")
	}
	rawRef, ok := obj["ref"]
	if !ok {
		return zero, fmt.Errorf("blob 'ref' missing")
	}
	var ref CIDLink
	switch v := rawRef.(type) {
	case map[string]any:
		cl, err := parseLink(v)
		if err != nil {
			return zero, err
		}
		ref = cl
	case cbor.CID:
		ref = CIDLink(v)
	default:
		return zero, fmt.Errorf("blob 'ref' unexpected type")
	}
	return Blob{Size: size, MimeType: mimeType, Ref: ref}, nil
}

func parseLegacyBlob(obj map[string]any) (Blob, error) {
	var zero Blob
	mimeType, ok := obj["mimeType"].(string)
	if !ok {
		return zero, fmt.Errorf("blob 'mimeType' missing or not a string")
	}
	c, err := parseAnyCID(obj["cid"])
	if err != nil {
		if cidutil.IsUnsupported(err) {
			return zero, unsupportedCID(err)
		}
		return zero, fmt.Errorf("invalid CID: %w", err)
	}
	return Blob{Size: -1, MimeType: mimeType, Ref: CIDLink(c)}, nil
}

// unsupportedCID refuses a well-formed link DAG-CBOR in atproto cannot carry
// (and atmos cannot encode): anything but CIDv1, SHA-256, dag-cbor or raw.
// atdata accepted them and wrote them into records.
// The message names the CID in go-cid's canonical text, as before.
func unsupportedCID(err error) error {
	return &unsupportedCIDError{err}
}

type unsupportedCIDError struct{ err error }

func (e *unsupportedCIDError) Error() string {
	var u *cidutil.UnsupportedError
	if errors.As(e.err, &u) {
		return "unsupported CID in record: " + u.String()
	}
	return "unsupported CID in record: " + e.err.Error()
}

func (e *unsupportedCIDError) Unwrap() error { return e.err }

// parseAnyCID takes what go-cid's cid.Parse took: a string, raw CID bytes or
// an already-decoded link.
func parseAnyCID(v any) (cbor.CID, error) {
	switch x := v.(type) {
	case string:
		return cidutil.Parse(x)
	case []byte:
		return cidutil.Cast(x)
	case cbor.CID:
		if !x.Defined() {
			return cbor.CID{}, errUndefinedLink
		}
		return x, nil
	default:
		return cbor.CID{}, fmt.Errorf("can't parse %+v as Cid", v)
	}
}
