package server

import (
	"runtime"
	"testing"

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
