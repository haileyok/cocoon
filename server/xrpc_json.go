package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/haileyok/cocoon/internal/lexcheck"
	"github.com/haileyok/cocoon/internal/rawjson"
	"github.com/labstack/echo/v4"
)

// writeXRPCError answers with an XRPC error body. Every error the AppView
// proxy and the handlers around it make up goes through here. An empty name or
// message is left out.
func writeXRPCError(e echo.Context, status int, name, message string) error {
	return e.JSON(status, struct {
		Error   string `json:"error,omitempty"`
		Message string `json:"message,omitempty"`
	}{name, message})
}

func writeInvalidRequest(e echo.Context, message string) error {
	return writeXRPCError(e, http.StatusBadRequest, "InvalidRequest", message)
}

// badBodyError is a request body the client got wrong.
type badBodyError struct{ name, message string }

func (e *badBodyError) Error() string { return e.message }

// readCheckedJSON reads a JSON request body and checks it against schema, which
// also fills in defaults. A *badBodyError is the client's mistake.
func readCheckedJSON(r *http.Request, schema lexcheck.Schema) (json.RawMessage, error) {
	contentType := r.Header.Get("Content-Type")
	if contentType == "" {
		if r.ContentLength == 0 {
			return nil, &badBodyError{"InvalidRequest", "A request body is expected but none was provided"}
		}
		return nil, &badBodyError{"InvalidRequest", "Request encoding (Content-Type) required but not provided"}
	}
	if mediaType, _, _ := strings.Cut(contentType, ";"); strings.TrimSpace(mediaType) != "application/json" {
		return nil, &badBodyError{"InvalidRequest", "Wrong request encoding (Content-Type): " + strings.TrimSpace(mediaType)}
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	if len(body) == 0 {
		body = []byte("{}") // as the reference's body parser has it
	}
	body = rawjson.Trim(body)
	if !rawjson.Valid(body) || (body[0] != '{' && body[0] != '[') {
		return nil, &badBodyError{"SyntaxError", "The request body is not valid JSON"}
	}
	checked, err := schema.Check(body)
	if err != nil {
		return nil, &badBodyError{"InvalidRequest", err.Error()}
	}
	return checked, nil
}

// writeBodyError answers a failed readCheckedJSON.
func writeBodyError(e echo.Context, err error) error {
	var bad *badBodyError
	if errors.As(err, &bad) {
		return writeXRPCError(e, http.StatusBadRequest, bad.name, bad.message)
	}
	return err
}
