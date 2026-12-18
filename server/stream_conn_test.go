package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/haileyok/cocoon/internal/firehose"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/gt"
)

// accountEvent has a frame of the given size.
func accountEvent(t *testing.T, size int) *firehose.Event {
	t.Helper()
	evt := func(status int) (*firehose.Event, int) {
		e := &firehose.Event{RepoAccount: &comatproto.SyncSubscribeRepos_Account{DID: "did:plc:x", Time: "2026-01-01T00:00:00Z", Status: gt.Some(strings.Repeat("x", status))}}
		b, err := e.AppendFrame(nil)
		if err != nil {
			t.Fatal(err)
		}
		return e, len(b)
	}
	status := max(0, size-200)
	for {
		e, n := evt(status)
		if n >= size {
			if n > size {
				t.Fatalf("no event of %d bytes", size)
			}
			return e
		}
		status++
	}
}

// What the websocket package reads is each event's frame, whatever its size, and
// whether several go out at once.
func TestStreamConnSendsWebSocketMessages(t *testing.T) {
	var events []*firehose.Event
	for _, size := range []int{100, 124, 125, 126, 127, 5000, 65534, 65535, 65536, 65537, 1 << 20} {
		for _, encoded := range []bool{false, true} {
			evt := accountEvent(t, size)
			if encoded {
				if err := evt.Preserialize(); err != nil {
					t.Fatal(err)
				}
			}
			events = append(events, evt)
		}
	}
	for _, network := range []string{"tcp", "pipe"} {
		stream, client, _ := upgraded(t, network)
		go func() {
			if err := stream.send(events...); err != nil {
				t.Error(err)
			}
			for _, evt := range events {
				if err := stream.send(evt); err != nil {
					t.Error(err)
				}
			}
			for i, m := range stream.messages[:cap(stream.messages)] {
				if m != nil {
					t.Errorf("message %d is kept after it was sent", i)
				}
			}
			stream.Close()
		}()
		_ = client.SetReadDeadline(time.Now().Add(30 * time.Second))
		for i := range 2 * len(events) {
			kind, got, err := client.ReadMessage()
			if err != nil {
				t.Fatalf("%s: message %d: %v", network, i, err)
			}
			want, err := events[i%len(events)].AppendFrame(nil)
			if err != nil {
				t.Fatal(err)
			}
			if kind != websocket.BinaryMessage || !bytes.Equal(got, want) {
				t.Errorf("%s: message %d, of %d bytes, came as type %d with %d bytes", network, i, len(want), kind, len(got))
			}
		}
	}
}

// upgraded returns both ends of a WebSocket, and the server's connection.
func upgraded(t *testing.T, network string) (stream *streamConn, client, server *websocket.Conn) {
	t.Helper()
	var ln net.Listener
	var conn net.Conn
	var err error
	if network == "pipe" {
		ours, theirs := net.Pipe()
		ln, conn = &oneConnListener{conn: ours, closed: make(chan struct{})}, theirs
	} else {
		if ln, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if conn, err = net.Dial("tcp", ln.Addr().String()); err != nil {
			t.Fatal(err)
		}
	}
	upgrades := make(chan struct{})
	h := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(upgrades)
		stream = new(streamConn)
		var err error
		if server, err = new(websocket.Upgrader).Upgrade(streamHijacker{w, stream}, r, nil); err != nil {
			t.Error(err)
		}
	})}
	go h.Serve(ln)
	t.Cleanup(func() { h.Close() })
	client, _, err = websocket.NewClient(conn, &url.URL{Scheme: "ws", Host: "pds.test"}, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	<-upgrades
	t.Cleanup(func() { stream.Close(); client.Close() })
	return stream, client, server
}

// A consumer may take long for many events, but not for one. When it does, its
// pings buy it no time, and nothing is written that it could take for the rest of
// the event.
func TestStreamConnTimeLimit(t *testing.T) {
	defer func(prev time.Duration) { wsWriteTimeout = prev }(wsWriteTimeout)
	wsWriteTimeout = time.Second
	ours, theirs := net.Pipe()
	defer ours.Close()
	if err := theirs.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	stream := &streamConn{Conn: ours}
	var events []*firehose.Event
	for range 10 {
		events = append(events, accountEvent(t, 200))
	}
	result := make(chan error, 1)
	go func() { result <- stream.send(events...) }()
	m := make([]byte, 204) // with its header
	for i := range 9 {
		time.Sleep(wsWriteTimeout * 3 / 10)
		if _, err := io.ReadFull(theirs, m); err != nil {
			t.Fatalf("event %d: %v", i, err)
		}
	}
	if _, err := io.ReadFull(theirs, m[:50]); err != nil {
		t.Fatal(err)
	}

	// A pong, as the websocket package writes it.
	pong := make(chan error, 1)
	go func() {
		if err := stream.SetWriteDeadline(time.Now().Add(time.Hour)); err != nil {
			t.Error(err)
		}
		_, err := stream.Write([]byte("pong"))
		pong <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("sending ended with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("it doesn't give up")
	}
	if err := <-pong; !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("the pong was written, or failed with %v", err)
	}
	ours.Close()
	if rest, _ := io.ReadAll(theirs); len(rest) != 0 {
		t.Errorf("%d bytes came after the unfinished event: %q", len(rest), rest)
	}
}

// No event follows a close frame, or lands in a pong that got stuck.
func TestStreamConnAfterControlFrames(t *testing.T) {
	defer func(prev time.Duration) { wsWriteTimeout = prev }(wsWriteTimeout)
	wsWriteTimeout = 100 * time.Millisecond
	for _, tc := range []struct {
		name  string
		write func(client *websocket.Conn, server *websocket.Conn)
		want  error
	}{
		{"close", func(client, server *websocket.Conn) {
			read := make(chan struct{})
			go func() {
				defer close(read)
				client.ReadMessage()
			}()
			defer func() { <-read }()
			if err := server.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(1000, ""), time.Now().Add(10*time.Second)); err != nil {
				t.Error(err)
			}
		}, websocket.ErrCloseSent},
		{"stuck pong", func(client, server *websocket.Conn) {
			go io.ReadFull(client.NetConn(), make([]byte, 20))
			if err := server.WriteControl(websocket.PongMessage, make([]byte, 100), time.Now().Add(wsWriteTimeout)); err == nil {
				t.Error("the pong went out")
			}
		}, os.ErrDeadlineExceeded},
	} {
		stream, client, server := upgraded(t, "pipe")
		tc.write(client, server)
		after := make(chan []byte)
		go func() {
			b, _ := io.ReadAll(client.NetConn())
			after <- b
		}()
		if err := stream.send(accountEvent(t, 200)); !errors.Is(err, tc.want) {
			t.Errorf("%s: an event after it: %v, want %v", tc.name, err, tc.want)
		}
		stream.Close()
		if b := <-after; len(b) != 0 {
			t.Errorf("%s: %d bytes came after it: %q", tc.name, len(b), b)
		}
	}
}

// The same over TCP, where many events go out in one system call that ends in the
// middle of one.
func TestSlowStreamOverTCP(t *testing.T) {
	defer func(prev time.Duration) { wsWriteTimeout = prev }(wsWriteTimeout)
	wsWriteTimeout = time.Second
	stream, client, _ := upgraded(t, "tcp")
	if err := stream.Conn.(*net.TCPConn).SetWriteBuffer(100_000); err != nil {
		t.Fatal(err)
	}
	if err := client.NetConn().(*net.TCPConn).SetReadBuffer(100_000); err != nil {
		t.Fatal(err)
	}
	var events []*firehose.Event
	for range 20 {
		events = append(events, accountEvent(t, 100_000))
	}
	result := make(chan error, 1)
	go func() { result <- stream.send(events...) }()
	want := mustFrame(t, events[0])
	_ = client.SetReadDeadline(time.Now().Add(30 * time.Second))
	for i := range events {
		time.Sleep(wsWriteTimeout / 10) // two seconds for all
		if _, got, err := client.ReadMessage(); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("event %d: %d bytes, %v", i, len(got), err)
		}
	}
	if err := <-result; err != nil {
		t.Errorf("a consumer that was slow, but not too slow: %v", err)
	}
}

// An event that comes alone is sent at once, through the whole of the server.
func TestSubscribeReposSendsAtOnce(t *testing.T) {
	s := newSubscribeTestServer(t)
	client := dialSubscribeRepos(t, startSubscribeReposServer(t, s), nil)
	defer func() {
		client.Close()
		for range 1000 { // other tests count the handlers
			if handlerGoroutines() == 0 {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Error("the handler goes on without its client")
	}()
	awaitFirstEvent(t, s, client)
	emit := func(n int) {
		for range n {
			s.evtman.AddEvent(context.Background(), accountEvent(t, 500))
		}
	}
	_ = client.SetReadDeadline(time.Now().Add(20 * time.Second))
	size := len(mustFrame(t, accountEvent(t, 500)))
	for i, n := range []int{1, 1, 1, 500, 1, 200} {
		emit(n)
		for got := 0; got < n; {
			_, b, err := client.ReadMessage()
			if err != nil {
				t.Fatalf("burst %d: %v after %d of %d", i, err, got, n)
			}
			if len(b) >= size { // not one of awaitFirstEvent's
				got++
			}
		}
	}
}

func mustFrame(t *testing.T, evt *firehose.Event) []byte {
	t.Helper()
	b, err := evt.AppendFrame(nil)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
