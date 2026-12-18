// Package xrpc is the request and error layer of cocoon's XRPC endpoints.
//
// It answers as the reference implementation does (packages/xrpc-server and
// packages/lex/lex-schema in bluesky-social/atproto): the same statuses, error
// names, messages and order of checks. A method's query parameters and JSON
// body are checked against the method's lexicon (see internal/lexicon), so a
// handler declares nothing: it asks for values by name.
package xrpc

import (
	"context"
	"errors"
	"github.com/haileyok/cocoon/internal/jsonscan"
	"net/http"
	"strconv"
	"strings"

	"github.com/labstack/echo/v4"
)

// StatusClientClosedRequest is nginx's status for a request whose client went
// away before the server answered. Nobody receives it; it keeps those
// requests out of the server-error logs and metrics.
const StatusClientClosedRequest = 499

// Error is an XRPC error response. It is also a Go error, so code below a
// handler can return one for the handler to pass to Write.
type Error struct {
	Status  int
	Name    string
	Message string
	// Headers, unless nil, sets what else the response says. Only Write calls it.
	Headers func(http.Header)

	cause error
}

// NewError returns an XRPC error. The name is what clients match on and the
// message is what people read; as in the reference, an empty one is replaced
// by the status's own ("InvalidRequest" and "Invalid Request" for 400), so
// neither can be missing from a response.
func NewError(status int, name, message string) *Error {
	if status < 400 || status > 599 {
		status = http.StatusInternalServerError
	}
	typ := typeOf(status)
	if name == "" {
		name = typ.name
	}
	if message == "" {
		message = typ.text
	}
	return &Error{Status: status, Name: name, Message: message}
}

// Wrap records what caused e, for logs. The caller never sees it.
func (e *Error) Wrap(cause error) *Error {
	c := *e
	c.cause = cause
	return &c
}

func (e *Error) Error() string {
	s := e.Name + ": " + e.Message
	if e.cause != nil {
		s += ": " + e.cause.Error()
	}
	return s
}

func (e *Error) Unwrap() error { return e.cause }

// responseType is an entry of the reference's ResponseType enum and its
// ResponseTypeStrings (packages/xrpc/src/types.ts).
type responseType struct{ name, text string }

var responseTypes = map[int]responseType{
	400: {"InvalidRequest", "Invalid Request"},
	401: {"AuthenticationRequired", "Authentication Required"},
	403: {"Forbidden", "Forbidden"},
	404: {"XRPCNotSupported", "XRPC Not Supported"},
	406: {"NotAcceptable", "Not Acceptable"},
	413: {"PayloadTooLarge", "Payload Too Large"},
	415: {"UnsupportedMediaType", "Unsupported Media Type"},
	429: {"RateLimitExceeded", "Rate Limit Exceeded"},
	500: {"InternalServerError", "Internal Server Error"},
	501: {"MethodNotImplemented", "Method Not Implemented"},
	502: {"UpstreamFailure", "Upstream Failure"},
	503: {"NotEnoughResources", "Not Enough Resources"},
	504: {"UpstreamTimeout", "Upstream Timeout"},
}

func typeOf(status int) responseType {
	if t, ok := responseTypes[status]; ok {
		return t
	}
	// Statuses the reference has no name for, such as 405, fall back to their
	// class.
	if status >= 500 {
		return responseTypes[500]
	}
	return responseTypes[400]
}

// The reference's standard errors, as values to return or pass to Write.

// ErrInvalidRequest is a 400 InvalidRequest with a reason.
func ErrInvalidRequest(message string) *Error {
	return NewError(http.StatusBadRequest, "InvalidRequest", message)
}

// ErrInternal is a 500 that records cause for the logs and tells the caller
// nothing about it.
func ErrInternal(cause error) *Error {
	return NewError(http.StatusInternalServerError, "", "").Wrap(cause)
}

// ErrAuthMissing is the answer to a request that should carry credentials and
// carries none.
func ErrAuthMissing() *Error { return NewError(http.StatusUnauthorized, "AuthMissing", "") }

// ErrInvalidToken is the answer to an unusable session token: 400, not 401.
func ErrInvalidToken(message string) *Error {
	return NewError(http.StatusBadRequest, "InvalidToken", message)
}

// ErrExpiredToken is the answer to an expired session token. Clients refresh
// their session when they see its name.
func ErrExpiredToken() *Error {
	return NewError(http.StatusBadRequest, "ExpiredToken", "Token has expired")
}

// Writers for handlers. Each writes the whole response and returns nil, or the
// error from the write.

// Fail writes an error response.
func Fail(e echo.Context, status int, name, message string) error {
	return Write(e, NewError(status, name, message))
}

// InvalidRequest writes a 400 InvalidRequest with a reason.
func InvalidRequest(e echo.Context, message string) error {
	return Write(e, ErrInvalidRequest(message))
}

// AuthMissing writes the 401 for absent credentials.
func AuthMissing(e echo.Context) error { return Write(e, ErrAuthMissing()) }

// InvalidToken writes the 400 for an unusable session token.
func InvalidToken(e echo.Context, message string) error {
	return Write(e, ErrInvalidToken(message))
}

// ExpiredToken writes the 400 for an expired session token.
func ExpiredToken(e echo.Context) error { return Write(e, ErrExpiredToken()) }

// InternalError writes a 500. cause is logged (pass nil if it was already) and
// the caller is told nothing about it.
func InternalError(e echo.Context, cause error) error { return Write(e, ErrInternal(cause)) }

// Write writes err as an XRPC error response, or on an endpoint of the OAuth
// provider as an OAuth one. An error that is not an *Error, or wraps none, is
// logged and becomes a 500.
func Write(e echo.Context, err error) error {
	var xe *Error
	if !errors.As(err, &xe) {
		xe = ErrInternal(err)
	}
	status, body := xe.Status, errorBody(xe.Name, xe.Message)
	if status == http.StatusInternalServerError {
		// Like the reference, never any detail.
		body = errorBody(xe.Name, responseTypes[500].text)
		if errors.Is(e.Request().Context().Err(), context.Canceled) {
			status = StatusClientClosedRequest
		} else if xe.cause != nil {
			e.Logger().Errorf("%s %s: %v", e.Request().Method, e.Request().URL.Path, xe.cause)
		}
	}
	h := e.Response().Header()
	if xe.Headers != nil {
		xe.Headers(h)
	}
	if IsOAuth(e.Request().URL.Path) {
		body = oauthErrorBody(status, xe.Name, xe.Message)
		h.Set("Content-Type", echo.MIMEApplicationJSON)
	} else {
		h.Set("Content-Type", contentTypeJSON)
		h.Set("ETag", etag(body))
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	e.Response().WriteHeader(status)
	_, err = e.Response().Write(body)
	return err
}

func errorBody(name, message string) []byte {
	b := make([]byte, 0, len(name)+len(message)+24)
	b = append(b, `{"error":`...)
	b = jsonscan.AppendString(b, name)
	b = append(b, `,"message":`...)
	b = jsonscan.AppendString(b, message)
	return append(b, '}')
}

const contentTypeJSON = "application/json; charset=utf-8"

// ErrorHandler is an echo HTTPErrorHandler. It gives every error a handler or
// echo itself returned the XRPC shape, and never shows one's text to the
// caller unless it was meant for them: an *Error, or an *echo.HTTPError that
// some code built with a message for a 4xx.
func ErrorHandler(err error, e echo.Context) {
	if e.Response().Committed {
		return
	}
	if werr := Write(e, fromEcho(err, e)); werr != nil {
		e.Logger().Error(werr)
	}
}

func fromEcho(err error, e echo.Context) error {
	var xe *Error
	if errors.As(err, &xe) {
		return err
	}
	var he *echo.HTTPError
	if !errors.As(err, &he) {
		return err
	}
	isXRPC := strings.HasPrefix(e.Request().URL.Path, "/xrpc/")
	switch {
	case he.Code == http.StatusMethodNotAllowed && isXRPC:
		// The reference's service proxy (pds/src/pipethrough.ts).
		return ErrInvalidRequest("XRPC requests only supports GET and POST")
	case he.Code == http.StatusNotFound && isXRPC:
		return ErrInvalidRequest("invalid xrpc path")
	case he.Code >= 500:
		return ErrInternal(err)
	}
	// Some handlers put the whole body in the error.
	if body, ok := he.Message.(map[string]any); ok {
		name, _ := body["error"].(string)
		message, _ := body["message"].(string)
		return NewError(he.Code, name, message)
	}
	if body, ok := he.Message.(map[string]string); ok {
		return NewError(he.Code, body["error"], body["message"])
	}
	// Binding and other failures inside echo carry an internal error and a
	// message that names Go types and fields.
	message := http.StatusText(he.Code)
	if text, ok := he.Message.(string); ok && he.Internal == nil {
		message = text
	}
	name := ""
	if _, known := responseTypes[he.Code]; !known || !isXRPC {
		// "XRPCNotSupported" says nothing about a missing web page.
		name = strings.ReplaceAll(http.StatusText(he.Code), " ", "")
	}
	return NewError(he.Code, name, message)
}
