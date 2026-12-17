package server

import (
	"errors"
	"net/http"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/plc"
)

var errDidTombstoned = xrpc.ErrInvalidRequest("Did is tombstoned")

// plcError is what a client is told when the PLC directory refuses a request
// made for it: the directory's own reason, as in the reference (the errorParser
// in pds/src/index.ts). Any other error, such as a directory that can't be
// reached, is returned unchanged.
func plcError(err error) error {
	var refused *plc.StatusError
	if !errors.As(err, &refused) {
		return err
	}
	msg := refused.Message
	if msg == "" {
		msg = "Unable to perform PLC operation"
	}
	status := http.StatusBadRequest
	if refused.StatusCode >= 500 {
		status = http.StatusBadGateway
	}
	return xrpc.NewError(status, "", msg).Wrap(err)
}
