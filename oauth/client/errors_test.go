package client

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"syscall"
	"testing"

	"github.com/bluesky-social/gttp"
)

func TestPublicReason(t *testing.T) {
	for _, tt := range []struct {
		err  error
		want string
	}{
		{&net.DNSError{Err: "no such host", Name: "a.dev", IsNotFound: true}, "Invalid hostname"},
		{&net.DNSError{Err: "server misbehaving", Name: "a.dev", Server: "10.0.0.2:53"}, ""},
		{&net.OpError{Op: "dial", Err: syscall.ECONNREFUSED}, "Connection refused"},
		{&net.OpError{Op: "read", Err: syscall.ECONNRESET}, "Connection error"},
		{x509.HostnameError{Certificate: &x509.Certificate{DNSNames: []string{"vault.internal"}}, Host: "a.dev"}, "TLS error"},
		{gttp.ErrBlockedByIPPolicy, ""},
		{&documentError{reason: "Response too large", cause: errors.New("detail")}, "Response too large"},
		{errors.New("anything else"), ""},
	} {
		if got := publicReason(fmt.Errorf("wrapped: %w", tt.err)); got != tt.want {
			t.Errorf("publicReason(%v) = %q, want %q", tt.err, got, tt.want)
		}
	}
}
