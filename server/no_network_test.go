package server

import (
	"context"
	"errors"
	"net"
)

// The tests ask nobody outside of this machine: no name can be looked up. Some of them
// have a server without a PLC directory of its own, which would ask the real one.
func init() {
	net.DefaultResolver.PreferGo = true
	net.DefaultResolver.Dial = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("the tests look up no names")
	}
}
