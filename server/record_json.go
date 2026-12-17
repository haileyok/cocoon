package server

import "github.com/haileyok/cocoon/internal/lexdata"

// appendRecord appends the JSON of a stored record as getRecord returns it and
// listRecords lists it. If the record can't be read it returns b and the error.
func appendRecord(b []byte, did, collection, rkey, cid string, value []byte) ([]byte, error) {
	start := b
	b = append(b, `{"uri":`...)
	b = lexdata.AppendJSONString(b, "at://"+did+"/"+collection+"/"+rkey)
	b = append(b, `,"cid":`...)
	b = lexdata.AppendJSONString(b, cid)
	b = append(b, `,"value":`...)
	b, err := lexdata.AppendStoredRecordJSON(b, value)
	if err != nil {
		return start, err
	}
	return append(b, '}'), nil
}
