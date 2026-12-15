// Package xrpcclient makes the few outbound XRPC calls cocoon issues itself
// (the getFeed generator lookup and requestCrawl) with exactly the request and
// response handling of indigo's xrpc.Client, which cocoon used before:
//
//   - only 200 is success; any other status is an *Error carrying the code;
//   - a success body is decoded with json.Decoder (first JSON value, matched
//     case-insensitively), and is not read at all when out is nil;
//   - no Accept header, no retries beyond what the http.Client does, no
//     response size cap beyond the caller's client.
//
// The one deliberate difference is the User-Agent: cocoon, not
// "indigo/<version>".
package xrpcclient

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
)

// UserAgent is sent on every request.
const UserAgent = "cocoon"

// Error is a non-200 XRPC response. Its message format matches indigo's
// xrpc.Error ("XRPC ERROR <code>: <wrapped>").
type Error struct {
	StatusCode int
	Wrapped    error
}

func (e *Error) Error() string {
	if e.Wrapped == nil {
		return fmt.Sprintf("XRPC ERROR %d", e.StatusCode)
	}
	return fmt.Sprintf("XRPC ERROR %d: %s", e.StatusCode, e.Wrapped)
}

func (e *Error) Unwrap() error { return e.Wrapped }

// ErrorBody is the {"error","message"} body of an XRPC error response.
type ErrorBody struct {
	ErrStr  string `json:"error"`
	Message string `json:"message"`
}

func (xe *ErrorBody) Error() string { return fmt.Sprintf("%s: %s", xe.ErrStr, xe.Message) }

// Query issues a GET to host/xrpc/nsid with params and decodes a 200 body
// into out.
func Query(ctx context.Context, hc *http.Client, host, nsid string, params url.Values, out any) error {
	return do(ctx, hc, http.MethodGet, host, nsid, params, nil, out)
}

// Procedure issues a POST with in JSON-encoded as the body and decodes a 200
// body into out, if out is non-nil.
func Procedure(ctx context.Context, hc *http.Client, host, nsid string, in, out any) error {
	return do(ctx, hc, http.MethodPost, host, nsid, nil, in, out)
}

func do(ctx context.Context, hc *http.Client, method, host, nsid string, params url.Values, in, out any) error {
	if hc == nil {
		hc = http.DefaultClient
	}
	var body *bytes.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	u := host + "/xrpc/" + nsid
	if len(params) > 0 {
		u += "?" + params.Encode()
	}
	var req *http.Request
	var err error
	if body != nil {
		req, err = http.NewRequestWithContext(ctx, method, u, body)
	} else {
		req, err = http.NewRequestWithContext(ctx, method, u, nil)
	}
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", UserAgent)

	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		var xe ErrorBody
		if err := json.NewDecoder(resp.Body).Decode(&xe); err != nil {
			return &Error{StatusCode: resp.StatusCode, Wrapped: fmt.Errorf("failed to decode xrpc error message: %w", err)}
		}
		return &Error{StatusCode: resp.StatusCode, Wrapped: &xe}
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			return fmt.Errorf("decoding xrpc response: %w", err)
		}
	}
	return nil
}
