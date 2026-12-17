package server

import (
	"bytes"
	"errors"
	"io"

	"github.com/haileyok/cocoon/internal/jsonscan"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/internal/lexicon"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/mst"
	"github.com/labstack/echo/v4"
)

// recordBodyLimit is the reference PDS's jsonLimit for createRecord, putRecord
// and applyWrites, in bytes.
const recordBodyLimit = 1_000_000

// bindRecordWrite is xrpc.Bind for the methods whose body holds records. The
// caller still has to read those with parseRecordInput.
func bindRecordWrite(e echo.Context, nsid string, req any) error {
	// Keep the body, for an error.
	var body bytes.Buffer
	if r := e.Request(); r.Body != nil {
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.TeeReader(r.Body, &body), r.Body}
	}
	bindErr := xrpc.Bind(e, nsid, req, xrpc.Limit(recordBodyLimit))
	if bindErr == nil {
		return nil
	}
	raw, err := jsonscan.Parse(body.Bytes())
	if err != nil {
		return bindErr
	}
	// The reference turns the whole body into lexicon data before it checks it
	// against the schema, so the errors of that come first.
	var inputErr lexdata.InputError
	if _, err := lexdata.ParseInput(raw); errors.As(err, &inputErr) {
		return xrpc.ErrInvalidRequest(inputErr.Error())
	}
	if patched := patchLegacyDeletes(raw); patched != nil {
		if _, err := lexicon.MethodFor(nsid).ParseInput(patched); err != nil {
			return xrpc.ErrInvalidRequest(err.Error())
		}
		return lexicon.Decode(raw, req)
	}
	return bindErr
}

// patchLegacyDeletes returns an applyWrites body with an NSID in place of each
// collection that a delete names and that is none, or nil if there is no such
// delete. Older versions of cocoon stored records in collections such as "foo",
// and this is the only way to delete them.
func patchLegacyDeletes(raw []byte) []byte {
	if raw[0] != '{' {
		return nil
	}
	writes, ok := jsonscan.Member(raw, "writes")
	if !ok || writes[0] != '[' {
		return nil
	}
	// Of two members with one name, the last counts.
	with := func(object []byte, member string) []byte {
		return append(object[:len(object)-1:len(object)-1], ","+member+"}"...)
	}
	found := false
	var list []byte
	for it := jsonscan.Array(writes); ; {
		write, ok := it.Next()
		if !ok {
			break
		}
		if isLegacyDelete(write) {
			found = true
			write = with(write, `"collection":"com.example.legacy"`)
		}
		list = append(append(list, ','), write...)
	}
	if !found {
		return nil
	}
	return with(raw, `"writes":[`+string(list[1:])+`]`)
}

// isLegacyDelete reports whether a raw write deletes from a collection that an
// older version could have stored but is no NSID.
func isLegacyDelete(write []byte) bool {
	if write[0] != '{' {
		return false
	}
	text := func(name string) string {
		if v, ok := jsonscan.Member(write, name); ok && v[0] == '"' {
			return jsonscan.String(v)
		}
		return ""
	}
	if text("$type") != string(OpTypeDelete) {
		return false
	}
	name := text("collection")
	_, err := atmos.ParseNSID(name)
	return err != nil && mst.IsValidMstKey(name+"/x")
}
