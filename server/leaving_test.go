package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	acomatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/gt"
	"github.com/labstack/echo/v4"

	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/logging"
	"github.com/haileyok/cocoon/internal/logging/logtest"
)

// A relay that leaves is no fault, whether it says so, or just goes in the middle of an
// event. One that names a fault of the server's, or that stops reading, is worth a look.
func TestRelayLeavingIsLoggedAtInfo(t *testing.T) {
	defer func(prev time.Duration) { wsWriteTimeout = prev }(wsWriteTimeout)
	const (
		written = "error writing message to relay"
		read    = "websocket error"
		closing = "error sending websocket close frame"
	)
	hang := func(c *websocket.Conn) { _ = c.NetConn().(*net.TCPConn).SetLinger(0); _ = c.Close() }
	closeWith := func(code int) func(*websocket.Conn) {
		return func(c *websocket.Conn) {
			_ = c.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, ""), time.Now().Add(time.Second))
			_, _, _ = c.ReadMessage()
			_ = c.Close()
		}
	}
	for _, tt := range []struct {
		name    string
		flood   bool // it doesn't read, so an event is being written
		timeout time.Duration
		leave   func(*websocket.Conn)
		want    map[string]string // each has to be there with this level
	}{
		{name: "says goodbye", leave: closeWith(websocket.CloseNormalClosure), want: map[string]string{read: "INFO"}},
		{name: "goes away", leave: closeWith(websocket.CloseGoingAway), want: map[string]string{read: "INFO"}},
		{name: "says nothing", leave: func(c *websocket.Conn) { _ = c.Close() }, want: map[string]string{read: "INFO"}},
		{name: "is reset while idle", leave: hang, want: map[string]string{read: "INFO"}},
		{name: "is reset during an event", flood: true, leave: hang, want: map[string]string{written: "INFO", read: "INFO", closing: "INFO"}},
		{name: "finds a fault", leave: closeWith(websocket.CloseProtocolError), want: map[string]string{read: "WARN"}},
		{name: "stops reading", flood: true, timeout: 200 * time.Millisecond, leave: func(*websocket.Conn) {}, want: map[string]string{written: "ERROR", closing: "WARN"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			wsWriteTimeout = 30 * time.Second
			if tt.timeout > 0 {
				wsWriteTimeout = tt.timeout
			}
			s := newSubscribeTestServer(t)
			log := &lockedBuffer{}
			s.logger = logging.New(log, slog.LevelInfo)
			done := make(chan struct{})
			e := echo.New()
			e.GET("/", func(c echo.Context) error { defer close(done); return s.handleSyncSubscribeRepos(c) })
			srv := httptest.NewServer(e)
			defer srv.Close()
			c, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
			for start := time.Now(); gaugeRelaysConnected(t) == 0; time.Sleep(time.Millisecond) {
				if time.Since(start) > 10*time.Second {
					t.Fatal("no subscription")
				}
			}
			if tt.flood {
				for range 64 { // more than the socket's buffers hold
					s.evtman.AddEvent(t.Context(), &firehose.Event{RepoAccount: &acomatproto.SyncSubscribeRepos_Account{
						Active: true, DID: "did:plc:big", Status: gt.Some(strings.Repeat("x", 256<<10)), Time: time.Now().Format(time.RFC3339),
					}})
				}
				time.Sleep(50 * time.Millisecond) // it is stuck in a write now
			}
			tt.leave(c)
			select {
			case <-done:
			case <-time.After(20 * time.Second):
				t.Fatal("the stream doesn't end")
			}
			for start := time.Now(); strings.Contains(fmt.Sprint(tt.want), read) && !strings.Contains(log.String(), read) && time.Since(start) < 5*time.Second; {
				time.Sleep(time.Millisecond) // the reader says it by itself
			}
			got := map[string]string{}
			for _, r := range logtest.Records(t, bytes.NewBufferString(log.String())) {
				msg, level := r["msg"].(string), r["level"].(string)
				if msg == written || msg == read || msg == closing {
					got[msg] = level
				} else if level != "INFO" {
					t.Errorf("also: %v", r)
				}
			}
			for msg, level := range tt.want {
				if got[msg] != level {
					t.Errorf("%q has level %q, want %q", msg, got[msg], level)
				}
				delete(got, msg)
			}
			for msg, level := range got { // the close frame can fail too, and our own close ends the reader
				if level != "INFO" {
					t.Errorf("%q has level %q as well", msg, level)
				}
			}
		})
	}
}

// If the client leaves during its answer, the handler's error isn't one of the server. The
// line keeps the status. Any other error stays, also one that comes when the client has
// left, and one of a client that is still there.
func TestClientLeavingIsLoggedAtInfo(t *testing.T) {
	started := make(chan struct{}, 1)
	begin := func(c echo.Context) context.Context {
		_, _ = io.WriteString(c.Response(), "the first part")
		c.Response().Flush()
		return c.Request().Context()
	}
	waitGone := func(ctx context.Context) {
		started <- struct{}{}
		<-ctx.Done()
	}
	for _, tt := range []struct {
		name          string
		handler       echo.HandlerFunc
		stays, atInfo bool
	}{
		{name: "a write fails", atInfo: true, handler: func(c echo.Context) error {
			begin(c)
			started <- struct{}{}
			for part := make([]byte, 64<<10); ; {
				if _, err := c.Response().Write(part); err != nil {
					return fmt.Errorf("writing: %w", err)
				}
			}
		}},
		{name: "a query is cancelled", atInfo: true, handler: func(c echo.Context) error {
			ctx := begin(c)
			waitGone(ctx)
			return fmt.Errorf("reading: %w", ctx.Err())
		}},
		{name: "a transaction is rolled back", atInfo: true, handler: func(c echo.Context) error {
			waitGone(begin(c))
			return fmt.Errorf("reading: %w", sql.ErrTxDone)
		}},
		{name: "another error after it left", handler: func(c echo.Context) error {
			waitGone(begin(c))
			return errors.New("database disk image is malformed")
		}},
		{name: "a timeout after it left", handler: func(c echo.Context) error {
			waitGone(begin(c))
			return fmt.Errorf("writing: %w", os.ErrDeadlineExceeded)
		}},
		{name: "an error while it is there", stays: true, handler: func(c echo.Context) error {
			begin(c)
			return errors.New("boom")
		}},
		{name: "something else was cancelled while it is there", stays: true, handler: func(c echo.Context) error {
			begin(c)
			return context.Canceled
		}},
		// limitClientFetches gives the handler another request.
		{name: "the handler's own context was cancelled while it is there", stays: true, handler: func(c echo.Context) error {
			ctx, cancel := context.WithCancel(begin(c))
			c.SetRequest(c.Request().WithContext(ctx))
			cancel()
			return ctx.Err()
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			log := &lockedBuffer{}
			e := echo.New()
			e.Logger.SetOutput(io.Discard)
			e.Pre(newRequestLogger(logging.New(log, slog.LevelInfo)))
			e.Use(compress)
			e.Use(clientClosedRequest)
			e.GET("/", tt.handler)
			srv := httptest.NewServer(defaultTransferLimits.handler(e))
			defer srv.Close()
			ctx, leave := context.WithCancel(t.Context())
			defer leave()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if !tt.stays {
				<-started
				leave()
			}
			_, _ = io.Copy(io.Discard, res.Body)
			for start := time.Now(); log.String() == ""; time.Sleep(time.Millisecond) {
				if time.Since(start) > 10*time.Second {
					t.Fatal("no line")
				}
			}
			line := logtest.Records(t, bytes.NewBufferString(log.String()))[0]
			level, msg := "ERROR", "Internal Server Error"
			if tt.atInfo {
				level, msg = "INFO", "client closed request"
			}
			if line["level"] != level || line["msg"] != msg {
				t.Errorf("got %v %q, want %v %q\n%s", line["level"], line["msg"], level, msg, log)
			}
			if status := line["response"].(map[string]any)["status"]; status != 500.0 {
				t.Errorf("the line has status %v", status)
			}
		})
	}
}
