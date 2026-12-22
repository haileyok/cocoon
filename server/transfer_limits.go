package server

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"time"
)

// transferLimits bound how long a client may take to send a body or to read a
// response. http.Server's ReadTimeout and WriteTimeout are for the whole of it,
// however large: at 5 minutes they cut a 100 MB import at 2.7 Mbit/s. With none
// at all, a client that sends a byte a minute holds its connection, and what
// its request holds in memory, for as long as it likes.
type transferLimits struct {
	// wait is how long a transfer may take whatever its size, and also the
	// longest pause in one. Only time spent waiting for the client counts.
	wait time.Duration
	// rate is how many bytes buy a second more.
	rate int64
}

var defaultTransferLimits = transferLimits{wait: 5 * time.Minute, rate: 16 << 10}

// handler applies the limits to h. The server resets both deadlines before the
// next request of a connection.
func (l transferLimits) handler(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := http.NewResponseController(w)
		if r.Body != nil && r.Body != http.NoBody {
			b := &limitedBody{ReadCloser: r.Body, transfer: transfer{limits: l, set: c.SetReadDeadline}}
			// For a body that the handler never reads, which the server does.
			b.begin(0)
			r.Body = b
		}
		h.ServeHTTP(&limitedWriter{ResponseWriter: w, transfer: transfer{limits: l, set: c.SetWriteDeadline}}, r)
	})
}

// transfer keeps the deadline of one direction.
type transfer struct {
	limits transferLimits
	set    func(time.Time) error

	moved  int64         // bytes so far
	waited time.Duration // for the client, so far

	begun       time.Time // the current read or write
	deadlineSet time.Time // when the deadline was last moved
	movedThen   int64     // moved, at that time
}

// piece is how much goes out under one deadline: what takes a quarter of wait
// at the lowest rate.
func (t *transfer) piece() int64 { return int64(t.limits.wait.Seconds()*float64(t.limits.rate)) / 4 }

// begin moves the deadline on before n bytes more. It doesn't if that was done
// a moment ago, for the sake of handlers that write a little at a time.
func (t *transfer) begin(n int64) {
	now := time.Now()
	t.begun = now
	if now.Sub(t.deadlineSet) < min(time.Second, t.limits.wait/10) && t.moved+n-t.movedThen < t.piece() {
		return
	}
	t.deadlineSet, t.movedThen = now, t.moved
	earned := time.Duration(float64(t.moved+n) / float64(t.limits.rate) * float64(time.Second))
	// It fails if the connection was hijacked or can't have deadlines (a test's
	// recorder), and then there is nothing to limit.
	_ = t.set(now.Add(min(t.limits.wait, t.limits.wait+earned-t.waited)))
}

func (t *transfer) end(n int) {
	t.moved += int64(n)
	t.waited += time.Since(t.begun)
}

type limitedBody struct {
	io.ReadCloser
	transfer
}

func (b *limitedBody) Read(p []byte) (int, error) {
	b.begin(0)
	n, err := b.ReadCloser.Read(p)
	b.end(n)
	if err == io.EOF {
		// From here the server reads only to notice that the client has gone.
		// A deadline would look like that to it, and cancel the handler.
		_ = b.set(time.Time{})
	}
	return n, err
}

type limitedWriter struct {
	http.ResponseWriter
	transfer
}

// Unwrap gives http.ResponseController the server's own writer.
func (w *limitedWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// Hijack is for the websocket package, which knows nothing of Unwrap. It ends
// the limits: Upgrade clears the deadlines.
func (w *limitedWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return http.NewResponseController(w.ResponseWriter).Hijack()
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	written := 0
	for {
		piece := p[written:min(len(p), written+int(w.piece()))]
		w.begin(int64(len(piece)))
		n, err := w.ResponseWriter.Write(piece)
		w.end(n)
		written += n
		if err != nil || written == len(p) {
			return written, err
		}
	}
}
