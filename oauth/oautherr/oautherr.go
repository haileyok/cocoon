// Package oautherr is the error OAuth code returns when the client should be
// told what went wrong. Code and Description are the reference PDS's, word for
// word: clients see them. The cause is for logs only, since it can name internal
// addresses, certificates and database errors.
package oautherr

import (
	"errors"
	"net/http"

	"github.com/labstack/echo/v4"
)

// Error codes, from RFC 6749 §5.2, RFC 7591 §3.2.2 and RFC 9449 §12.2.
// invalid_client_id is the reference's own.
const (
	InvalidClient         = "invalid_client"
	InvalidClientID       = "invalid_client_id"
	InvalidClientMetadata = "invalid_client_metadata"
	InvalidDpopProof      = "invalid_dpop_proof"
	InvalidGrant          = "invalid_grant"
	InvalidRedirectURI    = "invalid_redirect_uri"
	InvalidRequest        = "invalid_request"
)

// Error is an OAuth error response, plus why it happened.
type Error struct {
	Code        string
	Description string
	// Status is the HTTP status; zero means 400.
	Status int
	// WWWAuthenticate is sent as that header when set.
	WWWAuthenticate string
	// RetryAfter is sent as that header when set.
	RetryAfter string
	// Cause is never sent to the client.
	Cause error
}

// New returns a 400 with the given code and description. cause may be nil.
func New(code, description string, cause error) *Error {
	return &Error{Code: code, Description: description, Cause: cause}
}

// Error includes the cause, so it is for logs, not for responses.
func (e *Error) Error() string {
	s := e.Code + ": " + e.Description
	if e.Cause != nil {
		s += ": " + e.Cause.Error()
	}
	return s
}

func (e *Error) Unwrap() error { return e.Cause }

// Respond answers with err if it is, or wraps, an *Error. Anything else is our
// own fault, and gets the reference's 500, which says nothing about it. The
// caller logs err.
func Respond(c echo.Context, err error) error {
	var oe *Error
	if !errors.As(err, &oe) {
		oe = &Error{Code: "server_error", Description: "Server error", Status: http.StatusInternalServerError}
	}
	if oe.WWWAuthenticate != "" {
		c.Response().Header().Set("WWW-Authenticate", oe.WWWAuthenticate)
		c.Response().Header().Add("Access-Control-Expose-Headers", "WWW-Authenticate")
	}
	if oe.RetryAfter != "" {
		c.Response().Header().Set("Retry-After", oe.RetryAfter)
	}
	status := oe.Status
	if status == 0 {
		status = http.StatusBadRequest
	}
	return c.JSON(status, struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}{oe.Code, oe.Description})
}
