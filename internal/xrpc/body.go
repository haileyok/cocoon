package xrpc

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/haileyok/cocoon/internal/jsonscan"
	"github.com/haileyok/cocoon/internal/lexicon"
	"github.com/labstack/echo/v4"
	"golang.org/x/text/encoding/unicode"
)

// DefaultJSONLimit is the largest JSON body a method takes unless it says
// otherwise, before and after decompression (pds/src/index.ts).
const DefaultJSONLimit = 150 * 1024

// Option changes how a body is read.
type Option func(*options)

type options struct{ limit int64 }

// Limit sets the largest body to accept, in bytes.
func Limit(n int64) Option { return func(o *options) { o.limit = n } }

// Body is a method's JSON input after it was checked against its lexicon.
type Body struct {
	raw []byte
}

// Bind reads the request's JSON body for the method nsid, checks it against
// the method's lexicon and decodes it into dst, a pointer to a struct with
// json tags (see lexicon.Decode). If the body is not what the lexicon declares the
// error is a 4xx to pass to Write.
func Bind(e echo.Context, nsid string, dst any, opts ...Option) error {
	b, err := ReadBody(e, nsid, opts...)
	if err != nil {
		return err
	}
	return lexicon.Decode(b.raw, dst)
}

// ReadBody is Bind for a handler that wants the checked JSON itself.
func ReadBody(e echo.Context, nsid string, opts ...Option) (*Body, error) {
	m := lexicon.MethodFor(nsid)
	if m == nil || !m.HasSchema() {
		panic("xrpc: no JSON input in the lexicon of " + nsid)
	}
	o := options{limit: DefaultJSONLimit}
	for _, opt := range opts {
		opt(&o)
	}
	raw, err := readJSON(e.Request(), m.Encoding, o.limit)
	if err != nil {
		return nil, err
	}
	if raw, err = m.ParseInput(raw); err != nil {
		return nil, ErrInvalidRequest(err.Error())
	}
	b := &Body{raw: raw}
	e.Set(bodyKey, b)
	return b, nil
}

// JSON returns the whole body, as UTF-8 with no byte order mark and no space
// around it.
func (b *Body) JSON() []byte { return b.raw }

// Decode decodes the body into dst. See lexicon.Decode.
func (b *Body) Decode(dst any) error { return lexicon.Decode(b.raw, dst) }

// CheckEncoding returns the request's content type if it is one that encoding,
// a lexicon's input encoding, allows. Otherwise, or if there is no body, the
// error is the reference's 400.
func CheckEncoding(r *http.Request, encoding string) (string, error) {
	if !hasBodyHeaders(r) {
		return "", ErrInvalidRequest("A request body is expected but none was provided")
	}
	got := contentType(r.Header.Get("Content-Type"))
	if got == "" {
		return "", ErrInvalidRequest("Request encoding (Content-Type) required but not provided")
	}
	if encoding != "*/*" && got != encoding {
		return "", ErrInvalidRequest("Wrong request encoding (Content-Type): " + got)
	}
	return got, nil
}

// hasBodyHeaders reports whether the request declared a body, which may be
// empty.
func hasBodyHeaders(r *http.Request) bool {
	return r.ContentLength != 0 || len(r.TransferEncoding) > 0 || r.Header.Get("Content-Length") != ""
}

// CheckNoBody refuses a body on a method that takes none.
func CheckNoBody(r *http.Request) error {
	if r.ContentLength == 0 || r.Body == nil || r.Body == http.NoBody {
		return nil
	}
	if r.ContentLength < 0 {
		// A chunked body may turn out to be empty.
		var one [1]byte
		_, err := io.ReadFull(r.Body, one[:])
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return ErrInvalidRequest("Failed to process unexpected request body").Wrap(err)
		}
	}
	return ErrInvalidRequest("A request body was provided when none was expected")
}

// contentType is the media type of a Content-Type header, or "". Case is kept,
// as the reference compares it as sent.
func contentType(header string) string {
	if header == "" {
		return ""
	}
	if !strings.Contains(header, "/") {
		// The reference looks these up as file extensions, in a longer list
		// than Go's. "application" is an extension too.
		switch header {
		case "json":
			return "application/json"
		case "application":
			return "application/x-ms-application"
		}
		if t, _, _ := strings.Cut(mime.TypeByExtension("."+header), ";"); t != "" {
			return t
		}
		return ""
	}
	t, _, _ := strings.Cut(header, ";")
	return strings.TrimSpace(t)
}

func readJSON(r *http.Request, encoding string, limit int64) ([]byte, error) {
	if _, err := CheckEncoding(r, encoding); err != nil {
		return nil, err
	}
	charset := "utf-8"
	if header := r.Header.Get("Content-Type"); strings.Contains(header, ";") {
		if _, params, err := mime.ParseMediaType(header); err == nil && params["charset"] != "" {
			charset = strings.ToLower(params["charset"])
		}
	}
	if !strings.HasPrefix(charset, "utf-") {
		return nil, unsupportedCharset(charset)
	}
	b, err := readAll(r, limit)
	if err != nil {
		return nil, err
	}
	if b, err = toUTF8(b, charset); err != nil {
		return nil, err
	}
	// An empty body is an empty object to the reference's parser.
	if len(b) == 0 {
		return []byte("{}"), nil
	}
	if i := jsonscan.SkipSpace(b, 0); i < len(b) && b[i] != '{' && b[i] != '[' {
		// Its parser takes only objects and arrays.
		err = jsonscan.Unexpected(b, i)
	} else {
		b, err = jsonscan.Parse(b)
	}
	if err != nil {
		return nil, NewError(http.StatusBadRequest, "SyntaxError", err.Error())
	}
	return b, nil
}

func unsupportedCharset(charset string) *Error {
	return NewError(http.StatusUnsupportedMediaType, "UnsupportedMediaTypeError", `unsupported charset "`+strings.ToUpper(charset)+`"`)
}

func tooLarge() *Error {
	return NewError(http.StatusRequestEntityTooLarge, "PayloadTooLargeError", "request entity too large")
}

// readAll reads the body, decompressed, and refuses more than limit bytes of
// it on either side of the decompressor.
func readAll(r *http.Request, limit int64) ([]byte, error) {
	var body io.Reader = r.Body
	encoding := strings.ToLower(r.Header.Get("Content-Encoding"))
	switch encoding {
	case "", "identity":
		if r.ContentLength > limit {
			return nil, tooLarge()
		}
	case "gzip":
		z, err := gzip.NewReader(body)
		if err != nil {
			return nil, inflateError(err)
		}
		defer z.Close()
		body = z
	case "deflate":
		z, err := zlib.NewReader(body)
		if err != nil {
			return nil, inflateError(err)
		}
		defer z.Close()
		body = z
	default:
		return nil, NewError(http.StatusUnsupportedMediaType, "UnsupportedMediaTypeError", `unsupported content encoding "`+encoding+`"`)
	}
	var buf bytes.Buffer
	if n := r.ContentLength; n > 0 && encoding == "" {
		buf.Grow(int(n) + bytes.MinRead)
	}
	if _, err := buf.ReadFrom(io.LimitReader(body, limit+1)); err != nil {
		var xe *Error
		var max *http.MaxBytesError
		switch {
		case errors.As(err, &xe):
			return nil, xe
		case errors.As(err, &max):
			return nil, tooLarge()
		case encoding != "" && encoding != "identity":
			return nil, inflateError(err)
		}
		return nil, NewError(http.StatusBadRequest, "BadRequestError", "request aborted").Wrap(err)
	}
	if int64(buf.Len()) > limit {
		return nil, tooLarge()
	}
	return buf.Bytes(), nil
}

// inflateError is zlib's own error, which the reference passes on.
func inflateError(err error) *Error {
	message := "incorrect data check"
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		message = "unexpected end of file"
	case errors.Is(err, gzip.ErrHeader), errors.Is(err, zlib.ErrHeader):
		message = "incorrect header check"
	}
	return NewError(http.StatusBadRequest, "Error", message).Wrap(err)
}

func toUTF8(b []byte, charset string) ([]byte, error) {
	switch charset {
	case "utf-8":
		b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
		if !utf8.Valid(b) {
			b = []byte(lexicon.WellFormed(string(b)))
		}
		return b, nil
	case "utf-16", "utf-16le", "utf-16be":
		endian := unicode.LittleEndian
		if charset == "utf-16be" {
			endian = unicode.BigEndian
		}
		out, err := unicode.UTF16(endian, unicode.UseBOM).NewDecoder().Bytes(b)
		if err != nil {
			return nil, NewError(http.StatusBadRequest, "", "").Wrap(err)
		}
		return out, nil
	}
	return nil, unsupportedCharset(charset)
}
