package server

import (
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/klauspost/compress/gzip"
	"github.com/labstack/echo/v4"
)

// A response smaller than this isn't compressed, as in the reference.
const compressThreshold = 1024

// compressLevel is the fastest. Most of what is compressed is repos for relays,
// whose Go clients ask for gzip unasked, and JSON. See BenchmarkCompress.
const compressLevel = gzip.BestSpeed

var gzipWriters = sync.Pool{New: func() any {
	w, _ := gzip.NewWriterLevel(nil, compressLevel)
	return w
}}

// compress gzips responses for clients that accept it, by the reference PDS's
// rules (pds/src/util/compression.ts and the npm package compression), with
// these exceptions: deflate isn't offered, since every client that takes it
// takes gzip, and the pages that use cookies are left alone, so that their
// length says nothing about the secrets in them (BREACH).
func compress(next echo.HandlerFunc) echo.HandlerFunc {
	return func(e echo.Context) error {
		r, res := e.Request(), e.Response()
		path := r.URL.Path
		if r.Header.Get("Upgrade") != "" || usesCookies(path) {
			return next(e)
		}
		w := &compressWriter{
			ResponseWriter: res.Writer,
			accepted:       r.Method != http.MethodHead && acceptsGzip(r.Header.Values("Accept-Encoding")),
			length:         -1,
		}
		res.Writer = w
		defer func() { res.Writer = w.ResponseWriter }()
		err := next(e)
		whole := err == nil
		if err != nil && !res.Committed {
			// Echo would answer it after this returns, past w. It leaves an
			// error that has been answered alone.
			e.Error(err)
			whole = true
		}
		if cerr := w.finish(whole); err == nil {
			err = cerr
		}
		return err
	}
}

// compressWriter is a ResponseWriter that decides, when the headers are written
// or else when it has seen enough of the body, whether to compress.
type compressWriter struct {
	http.ResponseWriter
	accepted bool // the client takes gzip

	status  int
	length  int64 // the Content-Length the handler declared, or -1
	written int64
	held    []byte       // the start of a body of unknown length
	holding bool         // the decision waits for more of it
	gz      *gzip.Writer // if compressing
}

// Unwrap gives http.ResponseController the connection's own writer.
func (w *compressWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *compressWriter) WriteHeader(status int) {
	if w.status != 0 || status < 200 && status != http.StatusSwitchingProtocols {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	w.status = status
	h := w.Header()
	if n, err := strconv.ParseInt(h.Get("Content-Length"), 10, 64); err == nil {
		w.length = n
	}
	if !isCompressible(h) {
		w.ResponseWriter.WriteHeader(status)
		return
	}
	addVary(h, "Accept-Encoding")
	switch {
	case !w.accepted, h.Get("Content-Encoding") != "", h.Get("Content-Range") != "",
		status == http.StatusNoContent, status == http.StatusNotModified,
		0 <= w.length && w.length < compressThreshold:
		w.ResponseWriter.WriteHeader(status)
	case w.length < 0:
		w.holding = true
	default:
		w.start()
	}
}

// start sends the headers of a compressed response.
func (w *compressWriter) start() {
	h := w.Header()
	h.Set("Content-Encoding", "gzip")
	h.Del("Content-Length")
	w.gz = gzipWriters.Get().(*gzip.Writer)
	w.gz.Reset(w.ResponseWriter)
	w.ResponseWriter.WriteHeader(w.status)
}

func (w *compressWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	w.written += int64(len(b))
	if w.holding {
		if len(w.held)+len(b) < compressThreshold {
			w.held = append(w.held, b...)
			return len(b), nil
		}
		if err := w.release(true); err != nil {
			return 0, err
		}
	}
	if w.gz != nil {
		return w.gz.Write(b)
	}
	return w.ResponseWriter.Write(b)
}

// release ends the wait for more of the body.
func (w *compressWriter) release(compress bool) error {
	if !w.holding {
		return nil
	}
	w.holding = false
	held := w.held
	w.held = nil
	if compress {
		w.start()
		_, err := w.gz.Write(held)
		return err
	}
	w.ResponseWriter.WriteHeader(w.status)
	_, err := w.ResponseWriter.Write(held)
	return err
}

// FlushError sends what was written so far. It is what http.ResponseController
// and echo call.
func (w *compressWriter) FlushError() error {
	if err := w.release(true); err != nil {
		return err
	}
	if w.gz != nil {
		if err := w.gz.Flush(); err != nil {
			return err
		}
	}
	return http.NewResponseController(w.ResponseWriter).Flush()
}

// finish ends the response. If the handler failed, or wrote less than it
// declared, the gzip stream is left without its end, so that the client can
// tell: the length that would have told it is gone.
func (w *compressWriter) finish(ok bool) error {
	if err := w.release(false); err != nil {
		return err
	}
	if w.gz == nil {
		return nil
	}
	var err error
	if ok && (w.length < 0 || w.written == w.length) {
		err = w.gz.Close()
	}
	w.gz.Reset(nil)
	gzipWriters.Put(w.gz)
	w.gz = nil
	return err
}

// isCompressible is the reference's filter. Its list of types is far longer,
// but these are the ones it has in common with what a PDS serves.
func isCompressible(h http.Header) bool {
	if strings.Contains(strings.ToLower(h.Get("Cache-Control")), "no-transform") {
		return false
	}
	contentType := h.Get("Content-Type")
	if contentType == "application/vnd.ipld.car" {
		return true
	}
	t, _, _ := strings.Cut(contentType, ";")
	switch t = strings.ToLower(strings.TrimSpace(t)); t {
	case "application/json", "application/javascript", "application/xml", "application/wasm", "image/bmp":
		return true
	}
	return strings.HasPrefix(t, "text/") || strings.HasSuffix(t, "+json") || strings.HasSuffix(t, "+text") || strings.HasSuffix(t, "+xml")
}

// acceptsGzip reports whether an Accept-Encoding header prefers gzip to no
// encoding.
func acceptsGzip(values []string) bool {
	gzip, identity, rest := -1.0, -1.0, -1.0
	for _, value := range values {
		for item := range strings.SplitSeq(value, ",") {
			name, params, _ := strings.Cut(item, ";")
			q := 1.0
			if v, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(params)), "q="); ok {
				if f, err := strconv.ParseFloat(v, 64); err == nil {
					q = f
				}
			}
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "gzip":
				gzip = q
			case "identity":
				identity = q
			case "*":
				rest = q
			}
		}
	}
	if gzip < 0 {
		gzip = rest
	}
	return gzip > 0 && gzip >= identity
}
