package server

import "github.com/haileyok/cocoon/internal/recordcbor"

// unmarshalRecordCBOR decodes an already-stored or imported DAG-CBOR record;
// see recordcbor.Unmarshal.
func unmarshalRecordCBOR(b []byte) (map[string]any, error) {
	return recordcbor.Unmarshal(b)
}
