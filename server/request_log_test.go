package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/internal/logging"
	"github.com/haileyok/cocoon/internal/logging/logtest"
	"github.com/labstack/echo/v4"
	slogecho "github.com/samber/slog-echo"
)

// slogEchoLogger is what requestLines must write the same lines as.
func slogEchoLogger(w io.Writer, level slog.Level) echo.MiddlewareFunc {
	config := slogecho.DefaultConfig()
	config.WithCustomMessage = requestLogMessage
	return slogecho.NewWithConfig(logging.New(w, level).With("component", "slogecho"), config)
}

var logTimes = regexp.MustCompile(`"time":"[^"]+"|"latency":\d+`)

// TestRequestLines compares the log line of each request, byte by byte but for
// the times, with the one that slog-echo writes with slog.
func TestRequestLines(t *testing.T) {
	handlers := []echo.HandlerFunc{
		func(c echo.Context) error { return c.NoContent(200) },
		func(c echo.Context) error { return c.JSON(200, map[string]any{"a": strings.Repeat("x", 3000)}) },
		func(c echo.Context) error { _, err := io.Copy(c.Response(), c.Request().Body); return err },
		func(c echo.Context) error { _, _ = c.Request().Body.Read(make([]byte, 3)); return c.String(403, "no") },
		func(c echo.Context) error {
			c.Response().Header().Set(echo.HeaderXRequestID, "from the \"answer\"")
			return c.NoContent(304)
		},
		func(c echo.Context) error { // another request, with the same headers
			c.SetRequest(c.Request().WithContext(context.WithValue(c.Request().Context(), struct{}{}, 1)))
			return c.NoContent(520)
		},
		func(c echo.Context) error { return c.NoContent(502) },
		func(c echo.Context) error { return errors.New("boom \"\x01\xff\"") },
		func(c echo.Context) error { return fmt.Errorf("wrapped: %w", echo.NewHTTPError(418, "tea")) },
		func(c echo.Context) error { return echo.NewHTTPError(400, "account <not> found\n") },
		func(c echo.Context) error { return echo.NewHTTPError(500, "") },
		func(c echo.Context) error { return echo.NewHTTPError(400, map[string]any{"error": "X", "n": 1.5}) },
		func(c echo.Context) error { return echo.NewHTTPError(400, func() {}) }, // has no JSON
		func(c echo.Context) error { return echo.NewHTTPError(503).WithInternal(io.ErrUnexpectedEOF) },
		func(c echo.Context) error { return echo.ErrNotFound },
		func(c echo.Context) error { _ = c.String(200, "sent"); return errors.New("after the answer") },
	}
	alphabet := []rune("aZ09 /.:%&=<>\"\\\b\f\n\r\t\x00\x1f\x7f\u0080é€😀\u2028\u2029\ufffd")
	random := func(r *rand.Rand) string {
		b := []byte{}
		for range r.IntN(12) {
			if r.IntN(12) == 0 {
				b = append(b, byte(0x80+r.IntN(0x80))) // not UTF-8
			} else {
				b = append(b, string(alphabet[r.IntN(len(alphabet))])...)
			}
		}
		return string(b)
	}

	for _, level := range []slog.Level{slog.LevelDebug, slog.LevelWarn, slog.LevelError} {
		for i := range 600 {
			var lines, answers [2]string
			var started, ended time.Time
			for j, logger := range []func(w io.Writer) echo.MiddlewareFunc{
				func(w io.Writer) echo.MiddlewareFunc { return newRequestLogger(logging.New(w, level)) },
				func(w io.Writer) echo.MiddlewareFunc { return slogEchoLogger(w, level) },
			} {
				r := rand.New(rand.NewPCG(uint64(i), uint64(level)))
				req := httptest.NewRequest([]string{"GET", "POST"}[r.IntN(2)], "/x/y", strings.NewReader(random(r)))
				if r.IntN(2) == 0 {
					req.URL.RawQuery = url.Values{"repo": {"did:plc:abc"}, "q": {random(r)}}.Encode()
				} else if r.IntN(2) == 0 {
					req.URL.RawQuery = random(r)
				}
				if r.IntN(4) == 0 {
					req.URL.Path = "/" + random(r)
				}
				if r.IntN(4) == 0 {
					req.Host, req.Method = random(r), random(r)
				}
				for _, name := range []string{"Referer", echo.HeaderXRequestID} {
					if r.IntN(3) == 0 {
						req.Header.Set(name, random(r))
					}
				}
				handler := handlers[r.IntN(len(handlers))]

				var buf bytes.Buffer
				e := echo.New()
				e.Logger.SetOutput(io.Discard)
				e.Pre(logger(&buf))
				e.Any("/x/:name", handler)
				rec := httptest.NewRecorder()
				if j == 0 {
					started = time.Now()
				}
				e.ServeHTTP(rec, req)
				if j == 0 {
					ended = time.Now()
				}
				lines[j], answers[j] = buf.String(), fmt.Sprint(rec.Code, rec.Header(), rec.Body)
			}
			if logTimes.ReplaceAllString(lines[0], "T") != logTimes.ReplaceAllString(lines[1], "T") {
				t.Fatalf("seed %d:\n got %s\nwant %s", i, lines[0], lines[1])
			}
			if answers[0] != answers[1] {
				t.Fatalf("seed %d:\n got the answer %s\nwant %s", i, answers[0], answers[1])
			}
			if lines[0] == "" {
				continue
			}
			record := logtest.Records(t, bytes.NewBufferString(lines[0]))[0]
			at := func(v any) time.Time {
				got, err := time.Parse(time.RFC3339Nano, v.(string))
				if err != nil || got.Before(started.Add(-time.Millisecond)) || got.After(ended.Add(time.Millisecond)) {
					t.Fatalf("time %v, %v", v, err)
				}
				return got
			}
			request, response := record["request"].(map[string]any), record["response"].(map[string]any)
			from, to := at(request["time"]), at(response["time"])
			at(record["time"])
			if d := time.Duration(response["latency"].(float64)) - to.Sub(from); d.Abs() > time.Millisecond {
				t.Fatalf("latency is off by %v: %s", d, lines[0])
			}
		}
	}
}

// lineChan passes each line on.
type lineChan chan []byte

func (c lineChan) Write(line []byte) (int, error) {
	c <- bytes.Clone(line)
	return len(line), nil
}

// TestRequestLogWriters: handlers can do with the answer's writer what they
// could with slog-echo's, over a real connection.
func TestRequestLogWriters(t *testing.T) {
	var lines [2]string
	for j, logger := range []func(w io.Writer) echo.MiddlewareFunc{
		func(w io.Writer) echo.MiddlewareFunc { return newRequestLogger(logging.New(w, slog.LevelInfo)) },
		func(w io.Writer) echo.MiddlewareFunc { return slogEchoLogger(w, slog.LevelInfo) },
	} {
		written := make(lineChan, 3)
		e := echo.New()
		e.Pre(logger(written))
		e.GET("/copy", func(c echo.Context) error {
			rf, ok := c.Response().Writer.(io.ReaderFrom)
			if !ok {
				return errors.New("no ReadFrom")
			}
			_, err := rf.ReadFrom(strings.NewReader("copied"))
			return err
		})
		e.GET("/flush", func(c echo.Context) error {
			_, _ = c.Response().Write([]byte("one"))
			c.Response().Flush()
			_, err := c.Response().Write([]byte("two"))
			return err
		})
		e.GET("/hijack", func(c echo.Context) error {
			conn, _, err := c.Response().Hijack()
			if err != nil {
				return err
			}
			defer conn.Close()
			_, err = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nraw"))
			return err
		})
		srv := httptest.NewServer(e)
		for path, want := range map[string]string{"/copy": "copied", "/flush": "onetwo", "/hijack": "raw"} {
			resp, err := http.Get(srv.URL + path)
			if err != nil {
				t.Fatal(path, err)
			}
			got, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || string(got) != want {
				t.Errorf("%s: %q, %v, want %q", path, got, err, want)
			}
		}
		srv.Close()
		// It doesn't wait for the hijacked one's handler.
		var buf bytes.Buffer
		for range 3 {
			select {
			case line := <-written:
				buf.Write(line)
			case <-time.After(10 * time.Second):
				t.Fatalf("no more lines after %s", buf.String())
			}
		}
		var sorted []string
		for _, r := range logtest.Records(t, &buf) {
			request, response := r["request"].(map[string]any), r["response"].(map[string]any)
			sorted = append(sorted, fmt.Sprint(request["path"], response["status"], response["length"], r["msg"]))
		}
		for i := range sorted {
			for k := range i {
				if sorted[i] < sorted[k] {
					sorted[i], sorted[k] = sorted[k], sorted[i]
				}
			}
		}
		lines[j] = fmt.Sprint(sorted)
	}
	if lines[0] != lines[1] || lines[0] == "[]" {
		t.Errorf("got %s, want %s", lines[0], lines[1])
	}
}

func BenchmarkRequestLog(b *testing.B) {
	for name, logger := range map[string]echo.MiddlewareFunc{
		"slog-echo": slogEchoLogger(io.Discard, slog.LevelInfo),
		"lines":     newRequestLogger(logging.New(io.Discard, slog.LevelInfo)),
	} {
		b.Run(name, func(b *testing.B) {
			e := echo.New()
			e.Pre(logger)
			e.GET("/xrpc/com.atproto.repo.getRecord", func(c echo.Context) error { return nil })
			req := httptest.NewRequest("GET", "/xrpc/com.atproto.repo.getRecord?repo=did:plc:ewvi7nxzyoun6zhxrhs64oiz&collection=app.bsky.feed.post&rkey=3k2akzrxm2c2x", nil)
			w := httptest.NewRecorder()
			b.ReportAllocs()
			for b.Loop() {
				e.ServeHTTP(w, req)
			}
		})
	}
}
