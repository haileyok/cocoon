package server

import (
	"errors"
	"net/http"
	"runtime"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// A subscriber has nothing to say, and anyone may subscribe. What one sends is
// read, for its pongs and its close frame, but must not be kept in memory.
func TestSubscribeReposDoesNotBufferWhatClientsSend(t *testing.T) {
	s := newSubscribeTestServer(t)
	c := serveSubscribeRepos(t, s)("talkative")
	defer c.Close()

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	w, err := c.NextWriter(websocket.BinaryMessage)
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 1<<16)
	const size = 64 << 20
	for range size / len(chunk) {
		if _, err := w.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	// The stream goes on, and the handler has read the message once it answers.
	pong := make(chan struct{})
	c.SetPongHandler(func(string) error { close(pong); return nil })
	if err := c.WriteMessage(websocket.PingMessage, nil); err != nil {
		t.Fatal(err)
	}
	go func() { _, _, _ = c.ReadMessage() }()
	<-pong
	runtime.ReadMemStats(&after)
	if got := after.TotalAlloc - before.TotalAlloc; got > size/4 {
		t.Errorf("a client's message of %d MB took %d MB of memory", size>>20, got>>20)
	}
}

// nextClose reads to the end of the stream and returns the server's close
// frame.
func nextClose(t *testing.T, c *websocket.Conn) *websocket.CloseError {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for {
		_, _, err := c.ReadMessage()
		var ce *websocket.CloseError
		if errors.As(err, &ce) {
			return ce
		}
		if err != nil {
			t.Fatalf("the stream ended without a close frame: %v", err)
		}
	}
}

func TestSubscribeReposEchoesTheClientsClose(t *testing.T) {
	s := newSubscribeTestServer(t)
	dial := serveSubscribeRepos(t, s)
	for _, tc := range []struct {
		frame []byte
		want  websocket.CloseError
	}{
		{websocket.FormatCloseMessage(1000, "bye"), websocket.CloseError{Code: 1000, Text: "bye"}},
		{websocket.FormatCloseMessage(1001, ""), websocket.CloseError{Code: 1001}},
		{websocket.FormatCloseMessage(4000, "mine"), websocket.CloseError{Code: 4000, Text: "mine"}},
		{nil, websocket.CloseError{Code: websocket.CloseNoStatusReceived}},
	} {
		c := dial("closing")
		if err := c.WriteControl(websocket.CloseMessage, tc.frame, time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if got := nextClose(t, c); *got != tc.want {
			t.Errorf("close %q was answered with %v, want %v", tc.frame, got, &tc.want)
		}
		_ = c.Close()
	}
}

// The stream is public, so a web page may read it from its own origin.
func TestSubscribeReposTakesAnyOrigin(t *testing.T) {
	s := newSubscribeTestServer(t)
	c, _, err := websocket.DefaultDialer.Dial(startSubscribeReposServer(t, s), http.Header{"Origin": {"https://page.example"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
}
