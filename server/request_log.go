package server

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/labstack/echo/v4"
)

// requestLines is slogecho.NewWithConfig as newRequestLogger sets it up, for a
// logger that writes to lines. It puts each line together itself.
//
// It has to run before the router (echo.Pre), where a path has no parameters
// yet. So "params" is always empty, as it has been.
func requestLines(logger *slog.Logger, lines io.Writer) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			req, res := c.Request(), c.Response()
			start, path, query := time.Now(), req.URL.Path, req.URL.RawQuery
			in, out := &countedBody{ReadCloser: req.Body}, &countedWriter{ResponseWriter: res.Writer}
			req.Body, res.Writer = in, out

			err := next(c)
			if err != nil {
				if _, ok := err.(*echo.HTTPError); !ok {
					err = echo.NewHTTPError(http.StatusInternalServerError).WithInternal(err)
					c.Error(err)
				}
			}
			end := time.Now()

			status, cause := res.Status, err
			var httpErr *echo.HTTPError
			if errors.As(err, &httpErr) {
				status = httpErr.Code
				if msg, ok := httpErr.Message.(string); ok {
					cause = errors.New(msg)
				}
			}
			level := slog.LevelInfo
			if status >= http.StatusInternalServerError {
				level = slog.LevelError
			} else if status >= http.StatusBadRequest {
				level = slog.LevelWarn
			}
			if !logger.Enabled(c.Request().Context(), level) {
				return err
			}

			buf := linePool.Get().(*[]byte)
			b := append((*buf)[:0], `{"time":`...)
			b = appendLogTime(b, end)
			b = append(b, `,"level":"`...)
			b = append(b, level.String()...)
			// Where slog-echo logs, which queries may go by.
			b = append(b, `","source":"slog-echo@v1.21.0/middleware.go:313","msg":`...)
			b = appendLogString(b, requestLogMessage(c, cause))
			b = append(b, `,"component":"slogecho","request":{"time":`...)
			b = appendLogTime(b, start.UTC())
			for _, field := range [...]struct{ name, value string }{
				{`,"method":`, req.Method},
				{`,"host":`, req.Host},
				{`,"path":`, path},
				{`,"query":`, query},
				{`,"params":{},"route":`, c.Path()},
				{`,"referer":`, c.Request().Referer()},
				{`,"ip":`, c.RealIP()},
			} {
				b = append(b, field.name...)
				b = appendLogString(b, field.value)
			}
			b = append(b, `,"length":`...)
			b = strconv.AppendInt(b, in.bytes, 10)
			b = append(b, `},"response":{"time":`...)
			b = appendLogTime(b, end.UTC())
			b = append(b, `,"latency":`...)
			b = strconv.AppendInt(b, int64(end.Sub(start)), 10)
			b = append(b, `,"status":`...)
			b = strconv.AppendInt(b, int64(status), 10)
			b = append(b, `,"length":`...)
			b = strconv.AppendInt(b, out.bytes, 10)
			b = append(b, '}')
			id := req.Header.Get(echo.HeaderXRequestID)
			if id == "" {
				id = res.Header().Get(echo.HeaderXRequestID)
			}
			if id != "" {
				b = append(b, `,"id":`...)
				b = appendLogString(b, id)
			}
			if httpErr != nil {
				b = append(b, `,"error":`...)
				b = appendLogValue(b, slog.AnyValue(map[string]any{"code": httpErr.Code, "message": httpErr.Message, "internal": httpErr.Internal}))
				if httpErr.Internal != nil {
					b = append(b, `,"internal":`...)
					b = appendLogString(b, httpErr.Internal.Error())
				}
			}
			b = append(b, '}', '\n')
			_, _ = lines.Write(b)
			if cap(b) <= 16<<10 {
				*buf = b
				linePool.Put(buf)
			}
			return err
		}
	}
}

var linePool = sync.Pool{New: func() any { return new([]byte) }}

func appendLogTime(b []byte, t time.Time) []byte {
	b = append(b, '"')
	b = t.AppendFormat(b, time.RFC3339Nano)
	return append(b, '"')
}

// appendLogString appends s as slog's JSONHandler does.
func appendLogString(b []byte, s string) []byte {
	for i := range len(s) {
		if c := s[i]; c < ' ' || c > '~' || c == '"' || c == '\\' {
			return appendLogValue(b, slog.StringValue(s))
		}
	}
	b = append(b, '"')
	b = append(b, s...)
	return append(b, '"')
}

// appendLogValue has slog write a value that is rare in the request log.
func appendLogValue(b []byte, v slog.Value) []byte {
	var line bytes.Buffer
	h := slog.NewJSONHandler(&line, &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		if a.Key == "v" {
			return a
		}
		return slog.Attr{} // the time, level and message
	}})
	slog.New(h).Info("", slog.Attr{Key: "v", Value: v})
	return append(b, bytes.TrimSuffix(bytes.TrimPrefix(line.Bytes(), []byte(`{"v":`)), []byte("}\n"))...)
}

// countedBody counts what is read of a request's body.
type countedBody struct {
	io.ReadCloser
	bytes int64
}

func (r *countedBody) Read(b []byte) (int, error) {
	n, err := r.ReadCloser.Read(b)
	r.bytes += int64(n)
	return n, err
}

// countedWriter counts what is written of an answer's body. Like slog-echo's,
// it offers what handlers here use of the writer under it: flushing,
// connections of their own, and copying a file without reading it.
type countedWriter struct {
	http.ResponseWriter
	bytes int64
}

func (w *countedWriter) Write(b []byte) (int, error) {
	w.bytes += int64(len(b))
	return w.ResponseWriter.Write(b)
}

func (w *countedWriter) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		n, err := rf.ReadFrom(r)
		w.bytes += n
		return n, err
	}
	return io.Copy(struct{ io.Writer }{w}, r)
}

func (w *countedWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *countedWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, errors.New("Hijack not supported")
}
