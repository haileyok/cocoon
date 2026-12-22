package client

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"

	"github.com/haileyok/cocoon/oauth/oautherr"
)

// invalidMetadata and invalidRedirectURI refuse a client's metadata. Their
// text goes to the caller, and is the reference's (client-manager.ts
// validateClientMetadata). Use them for what the document says, never for what
// this server found while fetching it.
func invalidMetadata(format string, args ...any) error {
	return oautherr.New(oautherr.InvalidClientMetadata, fmt.Sprintf(format, args...), nil)
}

func invalidRedirectURI(format string, args ...any) error {
	return oautherr.New(oautherr.InvalidRedirectURI, fmt.Sprintf(format, args...), nil)
}

// documentError is a problem with a fetched document that the caller may be
// told about after the "Unable to obtain" prefix, such as "Unable to parse
// response as JSON".
type documentError struct {
	reason string
	cause  error
}

func (e *documentError) Error() string {
	if e.cause == nil {
		return e.reason
	}
	return e.reason + ": " + e.cause.Error()
}

func (e *documentError) Unwrap() error { return e.cause }

// unobtainable turns a failed metadata or JWKS lookup into what the caller is
// told. Errors that already are OAuth errors pass through.
func unobtainable(message string, err error) error {
	var oe *oautherr.Error
	if errors.As(err, &oe) {
		if len(oe.Description) > maxErrorText {
			return oautherr.New(oe.Code, shortText(oe.Description), nil)
		}
		return err
	}
	if reason := publicReason(err); reason != "" {
		message += ": " + reason
	}
	if text := err.Error(); len(text) > maxErrorText {
		err = errors.New(shortText(text))
	}
	return oautherr.New(oautherr.InvalidClientMetadata, shortText(message), err)
}

// keptError is a failed lookup without what it came from, such as a site's certificates.
type keptError struct{ text, reason string }

func (e *keptError) Error() string { return e.text }

// shortError is err with nothing that takes much memory. unobtainable makes the same of
// both.
func shortError(err error) error {
	var oe *oautherr.Error
	if errors.As(err, &oe) {
		return oautherr.New(oe.Code, shortText(oe.Description), nil)
	}
	return &keptError{shortText(err.Error()), shortText(publicReason(err))}
}

// maxErrorText is the most that is said about a client's document, which can have any
// number of mistakes, and texts of any length. It is enough for 50 mistakes.
const maxErrorText = 4000

// shortText is s, or its beginning up to the last whole character.
func shortText(s string) string {
	if len(s) <= maxErrorText {
		return s
	}
	return strings.ToValidUTF8(s[:maxErrorText], "") + "..."
}

// publicReason is the part of a fetch failure the reference tells the caller
// (fetch-request.ts extractInfo): one of a few fixed texts, or nothing. The
// rest, such as a name that resolves to a private address, would let anyone map
// this server's network through PAR.
func publicReason(err error) string {
	var (
		kept     *keptError
		doc      *documentError
		dns      *net.DNSError
		hostname x509.HostnameError
		unknown  x509.UnknownAuthorityError
	)
	switch {
	case errors.As(err, &kept):
		return kept.reason
	case errors.As(err, &doc):
		return doc.reason
	case errors.As(err, &dns) && dns.IsNotFound:
		return "Invalid hostname"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "Connection refused"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.ECONNABORTED):
		return "Connection error"
	case errors.As(err, &hostname):
		return "TLS error"
	case errors.As(err, &unknown) && unknown.Cert != nil && unknown.Cert.CheckSignatureFrom(unknown.Cert) == nil:
		return "Self-signed certificate"
	}
	return ""
}
