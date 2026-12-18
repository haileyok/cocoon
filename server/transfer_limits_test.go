package server

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/gorilla/websocket"
	"github.com/labstack/echo/v4"
)

// pipeListener hands the server one end of a net.Pipe, which has no buffer: a
// write waits for the other end to read it.
type pipeListener struct {
	conns chan net.Conn
	once  sync.Once
}

func (l *pipeListener) Accept() (net.Conn, error) {
	c, ok := <-l.conns
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}
func (l *pipeListener) Close() error   { l.once.Do(func() { close(l.conns) }); return nil }
func (l *pipeListener) Addr() net.Addr { return &net.UnixAddr{Name: "pipe"} }

// TestTransferLimits drives clients of various speeds against limits of 400 ms
// and 10 KB a second. The clock is simulated, so a busy machine can't make one of
// them slower than it is.
func TestTransferLimits(t *testing.T) { synctest.Test(t, testTransferLimits) }

func testTransferLimits(t *testing.T) {
	limits := transferLimits{wait: 400 * time.Millisecond, rate: 10_000}
	received := make(chan error, 1)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/upload":
			n, err := io.Copy(io.Discard, r.Body)
			if err == nil && n != r.ContentLength {
				err = fmt.Errorf("%d bytes", n)
			}
			received <- err
		case "/slow": // longer than the limit, before and after reading
			time.Sleep(limits.wait * 3 / 2)
			io.Copy(io.Discard, r.Body)
			time.Sleep(limits.wait * 3 / 2)
			received <- r.Context().Err()
		case "/unread":
			received <- nil
		case "/download":
			_, err := io.WriteString(w, strings.Repeat("x", 40_000))
			received <- err
			return
		}
		io.WriteString(w, "done")
	})
	ln := &pipeListener{conns: make(chan net.Conn)}
	srv := &http.Server{Handler: limits.handler(h)}
	go srv.Serve(ln)
	defer srv.Close()
	dial := func() net.Conn {
		ours, theirs := net.Pipe()
		ln.conns <- theirs
		return ours
	}
	upload := func(path string, size, piece int, pause time.Duration) (time.Duration, error) {
		c := dial()
		defer c.Close()
		go func() {
			fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: a\r\nContent-Length: %d\r\n\r\n", path, size)
			for sent := 0; sent < size; sent += piece {
				if _, err := io.WriteString(c, strings.Repeat("x", piece)); err != nil {
					return
				}
				time.Sleep(pause)
			}
		}()
		start := time.Now()
		answered := make(chan error, 1)
		go func() {
			resp, err := http.ReadResponse(bufio.NewReader(c), nil)
			if err == nil {
				_, err = io.ReadAll(resp.Body)
			}
			answered <- err
		}()
		err := <-received
		took := time.Since(start)
		if path != "/upload" || err == nil {
			err = errors.Join(err, <-answered)
		}
		return took, err
	}
	download := func(piece int, pause time.Duration) (time.Duration, error) {
		c := dial()
		defer c.Close()
		go func() {
			fmt.Fprintf(c, "GET /download HTTP/1.1\r\nHost: a\r\n\r\n")
			b := make([]byte, piece)
			for {
				if _, err := io.ReadFull(c, b); err != nil {
					return
				}
				time.Sleep(pause)
			}
		}()
		start := time.Now()
		err := <-received
		return time.Since(start), err
	}

	// Each of these is above the rate, and takes longer than the fixed limit.
	if took, err := upload("/upload", 20_000, 1000, 50*time.Millisecond); err != nil || took < 2*limits.wait {
		t.Errorf("upload at 20 KB/s: %v after %v", err, took)
	}
	if took, err := download(1000, 50*time.Millisecond); err != nil || took < 2*limits.wait {
		t.Errorf("download at 20 KB/s: %v after %v", err, took)
	}
	if _, err := upload("/slow", 10, 10, 0); err != nil {
		t.Errorf("slow handler: %v", err)
	}
	if _, err := upload("/slow", 0, 1, 0); err != nil {
		t.Errorf("slow handler without a body: %v", err)
	}
	// And these are below it.
	var timeout net.Error
	if took, err := upload("/upload", 20_000, 50, 50*time.Millisecond); !errors.As(err, &timeout) || !timeout.Timeout() || took > 3*limits.wait {
		t.Errorf("upload at 1 KB/s: %v after %v", err, took)
	}
	if took, err := download(50, 50*time.Millisecond); !errors.As(err, &timeout) || !timeout.Timeout() || took > 3*limits.wait {
		t.Errorf("download at 1 KB/s: %v after %v", err, took)
	}
	// A pause ends it, whatever was sent before.
	if took, err := upload("/upload", 200_000, 100_000, time.Hour); !errors.As(err, &timeout) || !timeout.Timeout() || took > 3*limits.wait {
		t.Errorf("stalled upload: %v after %v", err, took)
	}
	// So does a body that nobody reads.
	c := dial()
	defer c.Close()
	go fmt.Fprintf(c, "POST /unread HTTP/1.1\r\nHost: a\r\nContent-Length: 1000\r\n\r\nx")
	<-received
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadAll(c); err != nil {
		t.Errorf("the connection of an unread body was not closed: %v", err)
	}
	time.Sleep(time.Hour) // the stalled client still waits
}

// TestServedStack sends a WebSocket, an upload and a large compressed answer
// through everything that New puts in front of a handler.
func TestServedStack(t *testing.T) {
	s := newServerFromArgs(t, "test")
	if h := s.httpd; h.ReadTimeout != 0 || h.WriteTimeout != 0 || h.ReadHeaderTimeout == 0 || h.IdleTimeout == 0 {
		t.Fatalf("timeouts for a whole body, or none for what isn't a body: %v %v %v %v", h.ReadTimeout, h.WriteTimeout, h.ReadHeaderTimeout, h.IdleTimeout)
	}
	s.echo.POST("/test/echo", func(e echo.Context) error {
		b, err := io.ReadAll(e.Request().Body)
		if err != nil {
			return err
		}
		return e.JSON(200, string(b))
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go s.httpd.Serve(ln)
	t.Cleanup(func() { s.httpd.Close() })

	body := strings.Repeat("hello ", 20_000) // within the body limit
	for range 2 {                            // on one connection
		resp, err := http.Post("http://"+ln.Addr().String()+"/test/echo", "text/plain", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || !resp.Uncompressed || string(got) != `"`+body+`"` {
			t.Fatalf("%v, compressed %v, %d bytes", err, resp.Uncompressed, len(got))
		}
	}

	hdr := http.Header{"Accept-Encoding": {"gzip"}}
	c, resp, err := websocket.DefaultDialer.Dial("ws://"+ln.Addr().String()+"/xrpc/com.atproto.sync.subscribeRepos", hdr)
	if err != nil {
		answer, _ := io.ReadAll(resp.Body)
		t.Fatalf("%v: %d %s", err, resp.StatusCode, answer)
	}
	defer c.Close()
	if frame := readWSFrameEmitting(t, s, c); frame.header.MsgType != "#account" {
		t.Fatalf("got %+v", frame.header)
	}
}

func BenchmarkTransferLimits(b *testing.B) {
	p := make([]byte, 512)
	w := &limitedWriter{ResponseWriter: &discardResponse{h: http.Header{}}, transfer: transfer{limits: defaultTransferLimits, set: func(time.Time) error { return nil }}}
	for b.Loop() {
		w.Write(p)
	}
}
