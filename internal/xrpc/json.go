package xrpc

import (
	"bytes"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/labstack/echo/v4"
)

// JSONSerializer makes echo's Context.JSON write a body as the reference's
// express does: UTF-8 is named in the content type, nothing follows the value,
// the length is known, there is an ETag, and a GET may be answered 304.
type JSONSerializer struct{ echo.DefaultJSONSerializer }

var buffers = sync.Pool{New: func() any { return new(bytes.Buffer) }}

func putBuffer(buf *bytes.Buffer) {
	if buf.Cap() <= 1<<18 {
		buf.Reset()
		buffers.Put(buf)
	}
}

func (JSONSerializer) Serialize(e echo.Context, v any, _ string) error {
	buf := buffers.Get().(*bytes.Buffer)
	defer putBuffer(buf)
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	body := buf.Bytes()
	body = body[:len(body)-1] // the encoder ends with a newline

	h := e.Response().Header()
	oauth := IsOAuth(e.Request().URL.Path)
	if h.Get("Content-Type") == echo.MIMEApplicationJSON && !oauth {
		h.Set("Content-Type", contentTypeJSON)
	}
	return send(e, body, !oauth)
}

// JSONFrom answers 200 with the JSON that build appends to b, as Context.JSON
// does with a value. If build returns an error, nothing is written and the
// error is returned. What it appends to isn't its own after it returns.
func JSONFrom(e echo.Context, build func(b []byte) ([]byte, error)) error {
	buf := buffers.Get().(*bytes.Buffer)
	defer putBuffer(buf)
	body, err := build(buf.AvailableBuffer())
	if err != nil {
		return err
	}
	*buf = *bytes.NewBuffer(body) // which may be new memory, to keep instead
	e.Response().Header().Set("Content-Type", contentTypeJSON)
	e.Response().Status = http.StatusOK
	return send(e, body, true)
}

// Text answers with body as the reference's express does with a string.
func Text(e echo.Context, status int, contentType, body string) error {
	e.Response().Header().Set("Content-Type", contentType)
	e.Response().Status = status
	return send(e, []byte(body), true)
}

// send writes a response whose status and content type are set. With tag it has
// an ETag, and may become a 304.
func send(e echo.Context, body []byte, tag bool) error {
	r, w := e.Request(), e.Response()
	h := w.Header()
	if tag && h.Get("ETag") == "" {
		h.Set("ETag", etag(body))
	}
	if tag && w.Status == http.StatusOK && (r.Method == http.MethodGet || r.Method == http.MethodHead) && isFresh(r.Header, h.Get("ETag")) {
		h.Del("Content-Type")
		w.WriteHeader(http.StatusNotModified)
		return nil
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(w.Status)
	_, err := w.Write(body)
	return err
}

// etag is the weak tag that the npm package of that name gives body.
func etag(body []byte) string {
	sum := sha1.Sum(body)
	tag := append(make([]byte, 0, 48), `W/"`...)
	tag = strconv.AppendInt(tag, int64(len(body)), 16)
	tag = append(tag, '-')
	tag = base64.RawStdEncoding.AppendEncode(tag, sum[:])
	return string(append(tag, '"'))
}

// isFresh reports whether the client has the response with this tag already.
func isFresh(h http.Header, tag string) bool {
	have := h.Get("If-None-Match")
	if have == "" || strings.Contains(strings.ToLower(h.Get("Cache-Control")), "no-cache") {
		return false
	}
	if strings.TrimSpace(have) == "*" {
		return true
	}
	tag = strings.TrimPrefix(tag, "W/")
	for have := range strings.SplitSeq(have, ",") {
		if strings.TrimPrefix(strings.TrimSpace(have), "W/") == tag {
			return true
		}
	}
	return false
}
