// Package lexdata is cocoon's atproto data model: the generic record values
// cocoon reads, writes, stores and renders. It replaces indigo's atdata.
//
// Bytes on the wire are handled by atmos (strict DAG-CBOR) and encoding/json.
// The value rules (blobs, legacy blobs, $link/$bytes, size limits, the JSON
// rendering of CIDLink, Bytes and Blob) are atdata's, so records are parsed
// and rendered exactly as before. The entry points differ in what they take:
//
//   - ParseInput (records clients write) follows the reference PDS, with its
//     error messages.
//   - ParseJSON (records made inside the server, and space records) and
//     DecodeCBOR reject non-integral numbers, as the atproto data model
//     requires.
//   - DecodeStoredRecord (records already stored, or arriving in an imported
//     repo) also accepts finite float64 values, which other PDSes have
//     written in the wild (cocoon #62), the way the reference PDS does.
//
// Unlike cocoon's previous go-ipld-cbor fallback, nothing here accepts
// non-canonical CBOR (unsorted keys, non-minimal integers, indefinite
// lengths, undefined, float16/32) or links that are not CIDv1 SHA-256.
package lexdata

import (
	"encoding/base64"
	"encoding/json"

	"github.com/jcalabro/atmos/cbor"
)

// Limits, as in indigo atdata.
const (
	MaxCBORRecordSize   = 1 * 1024 * 1024
	MaxJSONRecordSize   = 2 * 1024 * 1024
	MaxRecordStringLen  = MaxCBORRecordSize
	MaxRecordBytesLen   = MaxCBORRecordSize
	MaxCBORNestedLevels = 32
	MaxCBORContainerLen = 128 * 1024
	MaxObjectKeyLen     = 8192
)

// CIDLink is a CID link value. It renders to JSON as {"$link": "<cid>"}.
type CIDLink cbor.CID

// CID returns the link as an atmos CID.
func (ll CIDLink) CID() cbor.CID { return cbor.CID(ll) }

func (ll CIDLink) String() string { return cbor.CID(ll).String() }

// IsDefined reports whether the link holds a CID.
func (ll CIDLink) IsDefined() bool { return cbor.CID(ll).Defined() }

func (ll CIDLink) MarshalJSON() ([]byte, error) {
	if !ll.IsDefined() {
		return nil, errUndefinedLink
	}
	return json.Marshal(map[string]string{"$link": ll.String()})
}

// Bytes is a byte-string value. It renders to JSON as {"$bytes": "<base64>"}.
type Bytes []byte

func (lb Bytes) MarshalJSON() ([]byte, error) {
	if lb == nil {
		return nil, errNilBytes
	}
	return json.Marshal(map[string]string{"$bytes": base64.RawStdEncoding.EncodeToString([]byte(lb))})
}

// Blob is a blob reference. Size is -1 for a legacy blob ({"cid",
// "mimeType"}), which renders back to JSON in its legacy shape but is written
// to CBOR as a current blob with size -1, as indigo did.
type Blob struct {
	Ref      CIDLink
	MimeType string
	Size     int64
}

func (b Blob) MarshalJSON() ([]byte, error) {
	if b.Size < 0 {
		return json.Marshal(struct {
			Cid      string `json:"cid"`
			MimeType string `json:"mimeType"`
		}{b.Ref.String(), b.MimeType})
	}
	return json.Marshal(struct {
		LexiconTypeID string  `json:"$type"`
		Ref           CIDLink `json:"ref"`
		MimeType      string  `json:"mimeType"`
		Size          int64   `json:"size"`
	}{"blob", b.Ref, b.MimeType, b.Size})
}
