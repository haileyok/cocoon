package server

import (
	"encoding/json"

	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/slurs"
	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/cbor"
)

// preparedRecord is a record value ready to be written: checked, encoded and
// addressed before the repository is locked.
type preparedRecord struct {
	cid  cbor.CID
	cbor []byte
}

// parseRecordInput reads a record from a request body. path is where the
// body holds it, for the error message.
func parseRecordInput(raw json.RawMessage, path string) (*lexdata.Object, error) {
	v, err := lexdata.ParseInput(raw)
	if err != nil {
		return nil, err
	}
	o, ok := v.(*lexdata.Object)
	if !ok {
		return nil, lexdata.InputError("Expected object value type at $." + path)
	}
	return o, nil
}

// prepareRecord readies a client's record for a key in collection, making the
// checks of the reference's prepareWrite in its order. It sets a missing $type.
// rkey is nil if the server is to choose the key.
func prepareRecord(collection string, rkey *string, record *lexdata.Object) (*preparedRecord, error) {
	switch t, ok := record.Get("$type"); {
	case !ok:
		record.Set("$type", collection)
	case t != collection:
		// ParseInput accepts only a string here.
		return nil, invalidWriteError("Invalid $type: expected " + collection + ", got " + t.(string))
	}
	if rkey != nil {
		if _, err := atmos.ParseRecordKey(*rkey); err != nil {
			return nil, invalidWriteError("Invalid record key: " + *rkey)
		}
		if slurs.Has(*rkey) {
			return nil, invalidWriteError("Unacceptable slur in record key")
		}
	}
	b, err := lexdata.EncodeInput(record)
	if err != nil {
		return nil, err
	}
	if _, err := lexdata.InputBlobs(record); err != nil {
		return nil, err
	}
	return &preparedRecord{cid: cbor.ComputeCID(cbor.CodecDagCBOR, b), cbor: b}, nil
}

// prepareRecordMap readies a record built inside the server. The JSON round
// trip turns its Go values into data model ones.
func prepareRecordMap(record MarshalableMap) (*preparedRecord, error) {
	raw, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	out, err := lexdata.ParseJSON(raw)
	if err != nil {
		return nil, invalidWriteError(err.Error())
	}
	b, err := lexdata.EncodeCBOR(out)
	if err != nil {
		return nil, err
	}
	return &preparedRecord{cid: cbor.ComputeCID(cbor.CodecDagCBOR, b), cbor: b}, nil
}
