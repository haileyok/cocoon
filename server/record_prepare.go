package server

import (
	"bytes"
	"encoding/json"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/lexicon"
	"github.com/haileyok/cocoon/internal/slurs"
	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/cbor"
)

// recordInput is a record from a request body.
type recordInput struct {
	collection string
	// rkey is nil if the server is to choose the key.
	rkey *string
	raw  json.RawMessage
	// record is raw as data. parseRecordInput sets it.
	record   *lexdata.Object
	validate *bool
	// path is where a validation error says the record is, ".record" unless
	// the request has several.
	path string
}

// preparedRecord is a record value ready to be written: checked, encoded and
// addressed before the repository is locked.
type preparedRecord struct {
	rkey string
	cid  cbor.CID
	cbor []byte
	// status is the response's validationStatus: "valid", "unknown", or nil if
	// the client turned validation off.
	status *string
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

// prepareRecord readies a client's record, making the checks of the
// reference's prepareWrite in its order. It sets a missing $type and key.
func (rm *RepoMan) prepareRecord(in recordInput) (*preparedRecord, error) {
	switch t, ok := in.record.Get("$type"); {
	case !ok:
		in.record.Set("$type", in.collection)
		in.raw = withMember(in.raw, `"$type":"`+in.collection+`"`)
	case t != in.collection:
		// ParseInput accepts only a string here.
		return nil, invalidWriteError("Invalid $type: expected " + in.collection + ", got " + t.(string))
	}
	out := &preparedRecord{}
	if in.rkey != nil {
		out.rkey = *in.rkey
		if _, err := atmos.ParseRecordKey(out.rkey); err != nil {
			return nil, invalidWriteError("Invalid record key: " + out.rkey)
		}
		if slurs.Has(out.rkey) {
			return nil, invalidWriteError("Unacceptable slur in record key")
		}
	} else {
		out.rkey = rm.clock.Next().String()
	}
	var err error
	if out.cbor, err = lexdata.EncodeInput(in.record); err != nil {
		return nil, err
	}
	if out.status, err = validateRecord(in, out.rkey); err != nil {
		return nil, err
	}
	if _, err := lexdata.InputBlobs(in.record); err != nil {
		return nil, err
	}
	out.cid = cbor.ComputeCID(cbor.CodecDagCBOR, out.cbor)
	return out, nil
}

// validateRecord checks a record and its key against the lexicon of its type.
// A type that has none here is refused only if the client asked for
// validation.
func validateRecord(in recordInput, rkey string) (status *string, err error) {
	if in.validate != nil && !*in.validate {
		return nil, nil
	}
	typ := lexicon.RecordFor(in.collection)
	if typ == nil {
		if in.validate != nil {
			return nil, invalidWriteError("Unknown lexicon type: " + in.collection)
		}
		return to.StringPtr("unknown"), nil
	}
	if err := typ.CheckKey(rkey); err != nil {
		return nil, invalidWriteError("Invalid record key for " + in.collection + ": " + err.Error())
	}
	if err := typ.Check(in.raw, in.path); err != nil {
		return nil, invalidWriteError("Invalid " + in.collection + " record: " + err.Error())
	}
	return to.StringPtr("valid"), nil
}

// withMember adds a member to a raw JSON object. If the object has one of that
// name, the new one counts: it is the last.
func withMember(object []byte, member string) []byte {
	object = bytes.TrimRight(object[:len(object)-1], " \t\r\n")
	out := append(make([]byte, 0, len(object)+len(member)+2), object...)
	if len(out) > 1 {
		out = append(out, ',')
	}
	return append(append(out, member...), '}')
}

// prepareRecordMap readies a record built inside the server. The JSON round
// trip turns its Go values into data model ones. Like a client's, it needs a
// $type: without one its bytes could also be a tree node's, and
// repoChange.storeBlocks counts on that not happening.
func prepareRecordMap(record MarshalableMap) (*preparedRecord, error) {
	if t, _ := record["$type"].(string); t == "" {
		return nil, invalidWriteError("Record has no $type")
	}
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
