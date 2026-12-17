package server

import "github.com/haileyok/cocoon/internal/lexdata"

// recordURIs makes the at-uris of one collection's records. The last one it
// returned is overwritten by the next.
type recordURIs struct {
	buf  []byte
	base int
}

func newRecordURIs(did, collection string) *recordURIs {
	base := "at://" + did + "/" + collection + "/"
	return &recordURIs{buf: append(make([]byte, 0, len(base)+32), base...), base: len(base)}
}

func (u *recordURIs) of(rkey []byte) []byte {
	u.buf = append(u.buf[:u.base], rkey...)
	return u.buf
}

// appendRecord appends the JSON of a stored record as getRecord returns it and
// listRecords lists it. If the record can't be read it returns b and the error.
func appendRecord(b []byte, uri, cid, value []byte) ([]byte, error) {
	start := b
	b = append(b, `{"uri":`...)
	b = lexdata.AppendJSONString(b, uri)
	b = append(b, `,"cid":`...)
	b = lexdata.AppendJSONString(b, cid)
	b = append(b, `,"value":`...)
	b, err := lexdata.AppendStoredRecordJSON(b, value)
	if err != nil {
		return start, err
	}
	return append(b, '}'), nil
}
