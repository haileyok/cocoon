package lexdata

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"

	"github.com/haileyok/cocoon/internal/ipfscompat"
	"github.com/ipfs/go-cid"
	"github.com/jcalabro/atmos/cbor"
)

// ParseJSON parses a record from client JSON for a new write: non-integral
// numbers are rejected and a legacy blob becomes a Blob with size -1. It is
// indigo atdata.UnmarshalJSON.
func ParseJSON(b []byte) (map[string]any, error) {
	if len(b) > MaxJSONRecordSize {
		return nil, fmt.Errorf("exceeded max JSON record size: %d", len(b))
	}
	var raw map[string]any
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	return strictFloats.topLevel(raw)
}

// DecodeCBOR decodes strict DAG-CBOR holding an atproto data-model object,
// rejecting non-integral numbers.
func DecodeCBOR(b []byte) (map[string]any, error) {
	return decode(b, strictFloats)
}

// DecodeStoredRecord decodes a record that is already stored or arrives in an
// imported repo. It accepts finite float64 values, which DecodeCBOR rejects.
func DecodeStoredRecord(b []byte) (map[string]any, error) {
	return decode(b, storedFloats)
}

func decode(b []byte, p floatPolicy) (map[string]any, error) {
	if len(b) > MaxCBORRecordSize {
		return nil, fmt.Errorf("exceeded max CBOR record size: %d", len(b))
	}
	v, err := cbor.Unmarshal(b)
	if err != nil {
		return nil, err
	}
	g, err := fromAtmos(v)
	if err != nil {
		return nil, err
	}
	if g == nil {
		// A top-level null: atdata decodes it into a nil map and accepts
		// it as {}.
		return p.topLevel(nil)
	}
	m, ok := g.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("top-level datum was not an object")
	}
	return p.topLevel(m)
}

// fromAtmos copies atmos values into the generic shape the parse rules take.
// Depth is bounded by atmos (cbor.MaxDepth,
// 128); atdata had no bound of its own.
func fromAtmos(v any) (any, error) {
	switch x := v.(type) {
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			g, err := fromAtmos(e)
			if err != nil {
				return nil, err
			}
			out[i] = g
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			g, err := fromAtmos(e)
			if err != nil {
				return nil, err
			}
			out[k] = g
		}
		return out, nil
	default:
		return v, nil
	}
}

// EncodeCBOR writes a data-model object as DAG-CBOR. It takes what the parse
// functions return (CIDLink, Bytes, Blob) as well as go-cid values, plain
// []byte and Go ints. Like indigo atdata.MarshalCBOR it does not re-validate
// the data model.
func EncodeCBOR(obj map[string]any) ([]byte, error) {
	v, err := toAtmos(obj)
	if err != nil {
		return nil, err
	}
	return cbor.Marshal(v)
}

func toAtmosCID(c cbor.CID) (cbor.CID, error) {
	if !c.Defined() {
		return cbor.CID{}, errUndefinedLink
	}
	return c, nil
}

// fromIPFS takes a go-cid value an older caller may still put in a map.
func fromIPFS(c cid.Cid) (cbor.CID, error) {
	if !c.Defined() {
		return cbor.CID{}, errUndefinedLink
	}
	return ipfscompat.FromIPFS(c)
}

func toAtmos(v any) (any, error) {
	switch x := v.(type) {
	case nil, bool, int64, float64, string:
		return x, nil
	case int:
		return int64(x), nil
	case int32:
		return int64(x), nil
	case uint32:
		return int64(x), nil
	case []byte:
		return x, nil
	case Bytes:
		return []byte(x), nil
	case cbor.CID:
		return toAtmosCID(x)
	case *cbor.CID:
		return toAtmosCID(*x)
	case cid.Cid:
		return fromIPFS(x)
	case *cid.Cid:
		return fromIPFS(*x)
	case CIDLink:
		return toAtmosCID(cbor.CID(x))
	case Blob:
		ref, err := toAtmosCID(cbor.CID(x.Ref))
		if err != nil {
			return nil, err
		}
		return map[string]any{"$type": "blob", "mimeType": x.MimeType, "ref": ref, "size": x.Size}, nil
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			a, err := toAtmos(e)
			if err != nil {
				return nil, err
			}
			out[i] = a
		}
		return out, nil
	case []string:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = e
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			a, err := toAtmos(e)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", k, err)
			}
			out[k] = a
		}
		return out, nil
	}
	// Named primitive types (atmos.DID, a version number type) encode as
	// their underlying value, as go-ipld-cbor did.
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.String:
		return rv.String(), nil
	case reflect.Bool:
		return rv.Bool(), nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return rv.Int(), nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if rv.Uint() > math.MaxInt64 {
			return nil, fmt.Errorf("lexdata: integer out of range: %d", rv.Uint())
		}
		return int64(rv.Uint()), nil
	}
	return nil, fmt.Errorf("lexdata: cannot encode %s", reflect.TypeOf(v))
}

// ExtractBlobs returns every Blob in a parsed value, depth first. It does not
// de-duplicate.
func ExtractBlobs(obj map[string]any) []Blob {
	return extractBlobs(obj)
}

func extractBlobs(atom any) []Blob {
	out := []Blob{}
	switch v := atom.(type) {
	case Blob:
		out = append(out, v)
	case []any:
		for _, el := range v {
			out = append(out, extractBlobs(el)...)
		}
	case map[string]any:
		for _, val := range v {
			out = append(out, extractBlobs(val)...)
		}
	}
	return out
}
