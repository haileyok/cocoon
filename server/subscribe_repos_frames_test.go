package server

import (
	"bytes"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/firehose"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/atmos/cbor"
	"gorm.io/gorm"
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
	// Goroutines of other tests allocate too. Keeping the message takes more
	// than its size, as the buffer has to grow.
	if got := after.TotalAlloc - before.TotalAlloc; got > size {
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

func TestSubscribeReposErrorFrames(t *testing.T) {
	expectError := func(t *testing.T, c *websocket.Conn, f wsFrame, name, message string) {
		t.Helper()
		if f.header.Op != -1 {
			t.Fatalf("frame {op:%d t:%q}, want an error frame", f.header.Op, f.header.MsgType)
		}
		if got := f.decodeError(t); got.Error != name || got.Message != message {
			t.Errorf("error frame %q %q, want %q %q", got.Error, got.Message, name, message)
		}
		if got := nextClose(t, c); got.Code != websocket.ClosePolicyViolation || got.Text != name {
			t.Errorf("closed with %v, want 1008 %s", got, name)
		}
	}

	t.Run("bad cursor", func(t *testing.T) {
		s := newSubscribeTestServer(t)
		c, _, err := websocket.DefaultDialer.Dial(startSubscribeReposServer(t, s)+"?cursor=abc", nil)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		expectError(t, c, readWSFrame(t, c), "InvalidRequest",
			"Invalid com.atproto.sync.subscribeRepos params: Expected integer value type (got \"abc\")")
	})

	// A relay always has a cursor.
	for name, cursor := range map[string]*int64{"slow consumer": nil, "slow consumer with a cursor": new(int64)} {
		t.Run(name, func(t *testing.T) {
			s := newSubscribeTestServer(t)
			s.evtman = firehose.NewEventManagerSized(s.evtpersister, 8, 8)
			c := dialSubscribeRepos(t, startSubscribeReposServer(t, s), cursor)
			defer c.Close()
			// These events aren't stored, so wait until it has joined the live stream.
			const probe, first = 500, 1000
			send := func(seq int64, blocks int) {
				s.evtpersister.Broadcast(&firehose.Event{RepoSync: &comatproto.SyncSubscribeRepos_Sync{
					DID: "did:plc:x", Seq: seq, Blocks: make([]byte, blocks), Time: "2026-01-01T00:00:00.000Z",
				}})
			}
			joined, stopped := make(chan struct{}), make(chan struct{})
			go func() {
				defer close(stopped)
				for seq := int64(probe); ; seq++ {
					send(seq, 1)
					select {
					case <-joined:
						return
					case <-time.After(50 * time.Millisecond):
					}
				}
			}()
			readWSFrame(t, c)
			close(joined)
			<-stopped
			// More than the socket's buffers and the queue hold together.
			for i := range int64(256) {
				send(first+i, 1<<17)
			}
			for next := int64(first); ; {
				f := readWSFrame(t, c)
				switch f.header.MsgType {
				case "#sync":
					var evt comatproto.SyncSubscribeRepos_Sync
					if err := evt.UnmarshalCBOR(f.body); err != nil || evt.Seq >= first && evt.Seq != next {
						t.Fatalf("event %d, want %d (%v)", evt.Seq, next, err)
					}
					if evt.Seq >= first {
						next++
					}
				default:
					expectError(t, c, f, "ConsumerTooSlow", "Stream consumer too slow")
					return
				}
			}
		})
	}
}

func TestSubscribeReposNeedsAWebsocket(t *testing.T) {
	s := newSubscribeTestServer(t)
	url := "http" + strings.TrimPrefix(startSubscribeReposServer(t, s), "ws")
	for _, tc := range []struct {
		header http.Header
		status int
	}{
		{http.Header{}, http.StatusUpgradeRequired},
		{http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Sec-Websocket-Version": {"13"}}, http.StatusBadRequest}, // no key
	} {
		req, err := http.NewRequest(http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header = tc.header
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.status || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
			t.Errorf("%v: %d %s, want %d and JSON", tc.header, resp.StatusCode, resp.Header.Get("Content-Type"), tc.status)
		}
		if tc.status == http.StatusUpgradeRequired && resp.Header.Get("Upgrade") != "websocket" {
			t.Errorf("a 426 has to name the protocol, got %v", resp.Header)
		}
	}
}

// Every connection with a cursor asks for the range of stored events. That must
// not read them all.
func TestEventSeqRangeReadsTheEndsOnly(t *testing.T) {
	s := newSubscribeTestServer(t)
	seedEvents(t, s, 5)
	gdb := s.evtpersister.Db
	var query string
	capture := func(tx *gorm.DB) { query = tx.Statement.SQL.String() }
	for _, p := range []interface {
		Register(string, func(*gorm.DB)) error
	}{watched(gdb).Callback().Row().After("gorm:row"), watched(gdb).Callback().Query().After("gorm:query"), watched(gdb).Callback().Raw().After("gorm:raw")} {
		if err := p.Register("test:capture", capture); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, _, err := s.evtpersister.EventSeqRange(t.Context()); err != nil || query == "" {
		t.Fatalf("captured %q, %v", query, err)
	}
	var plan []struct{ Detail sql.NullString }
	if err := gdb.Raw("EXPLAIN QUERY PLAN " + query).Scan(&plan).Error; err != nil || len(plan) == 0 {
		t.Fatalf("plan %v, %v", plan, err)
	}
	for _, step := range plan {
		if strings.HasPrefix(step.Detail.String, "SCAN event_records") {
			t.Errorf("%s reads every event: %s", query, step.Detail.String)
		}
	}
}

// Cursor 0 asks for every event. It is only outdated once some are gone.
func TestSubscribeReposFromTheStart(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, _ *testAccount) {
		if err := s.db.Exec(t.Context(), "DELETE FROM event_records", nil).Error; err != nil {
			t.Fatal(err)
		}
		restart := func() {
			t.Helper()
			// A handler goes on after its first frame, and reads s.evtman then.
			s.relayStreams.handlers.Wait()
			var err error
			if s.evtpersister, err = NewDbPersister(s.db.Client(), time.Hour); err != nil {
				t.Fatal(err)
			}
			s.evtman = firehose.NewEventManager(s.evtpersister)
		}
		restart()
		oldest, _ := seedEvents(t, s, 3)
		url := startSubscribeReposServer(t, s)
		first := func(cursor int64) string {
			t.Helper()
			c := dialSubscribeRepos(t, url, &cursor)
			defer c.Close()
			return readWSFrame(t, c).header.MsgType
		}

		for range 2 {
			if got := first(0); got != "#account" {
				t.Errorf("cursor 0 with every event stored got %s first, want the events", got)
			}
			// This one was handed out by some other database.
			if got := first(oldest - 100); got != "#info" {
				t.Errorf("a cursor from before the first event got %s first, want the notice", got)
			}
			restart() // remembers where the events started
		}
		if err := s.db.Exec(t.Context(), "DELETE FROM event_records WHERE seq = ?", nil, oldest).Error; err != nil {
			t.Fatal(err)
		}
		if got := first(0); got != "#info" {
			t.Errorf("cursor 0 with an event pruned got %s first, want the notice", got)
		}
		// A database that has events from before the start was recorded.
		if err := s.db.Exec(t.Context(), "DELETE FROM event_log_starts", nil).Error; err != nil {
			t.Fatal(err)
		}
		if got := first(0); got != "#info" {
			t.Errorf("cursor 0 with an unknown start got %s first, want the notice", got)
		}
	})
}

// The fields of #commit and #sync that cocoon used to write differently from
// the reference, as they arrive at a consumer. Times are in UTC, though the
// tests run elsewhere (see testutil_test.go).
func TestSubscribeReposCommitFrames(t *testing.T) {
	eachReadServer(t, func(t *testing.T, s *Server, acct *testAccount) {
		c := dialSubscribeRepos(t, startSubscribeReposServer(t, s), new(int64))
		defer c.Close()
		_, record := blobRecord(t, "attached")
		uploadTestBlob(t, s, acct, "attached")
		mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("k"), Record: &record})
		mustApply(t, s, acct.Did, Op{Type: OpTypeDelete, Collection: "app.bsky.feed.post", Rkey: strPtr("k")})
		repo := mustRepoActor(t, s, acct.Did)
		head, err := cbor.ParseCIDBytes(repo.Root)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.emitRepoSync(t.Context(), acct.Did, repo.Rev, head); err != nil {
			t.Fatal(err)
		}

		times := regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$`)
		var ops []string
		for {
			f := readWSFrame(t, c)
			body, err := cbor.Unmarshal(f.body)
			if err != nil {
				t.Fatal(err)
			}
			m := body.(map[string]any)
			if at, _ := m["time"].(string); !times.MatchString(at) {
				t.Errorf("%s has time %q", f.header.MsgType, at)
			} else if sent, err := time.Parse(time.RFC3339, at); err != nil || time.Since(sent).Abs() > time.Minute {
				t.Errorf("%s has time %s, which is not now", f.header.MsgType, at)
			}
			if f.header.MsgType == "#sync" && len(ops) == 2 {
				return
			}
			if f.header.MsgType != "#commit" {
				continue
			}
			if blobs, ok := m["blobs"].([]any); !ok || len(blobs) != 0 {
				t.Errorf("#commit has blobs %v, want []", m["blobs"])
			}
			op := m["ops"].([]any)[0].(map[string]any)
			ops = append(ops, op["action"].(string))
			if op["action"] != "delete" {
				continue
			}
			prev := op["prev"].(cbor.CID)
			r, err := carutil.NewReader(bytes.NewReader(m["blocks"].([]byte)))
			if err != nil {
				t.Fatal(err)
			}
			for {
				b, err := r.Next()
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				if b.CID == prev {
					t.Error("the #commit of a delete holds the deleted record")
				}
			}
		}
	})
}
