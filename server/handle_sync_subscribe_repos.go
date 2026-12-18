package server

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/metrics"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/gt"
	"github.com/labstack/echo/v4"
)

// wsWriteTimeout bounds how long a single frame write may block.
//
// The write path is synchronous, and Upgrade clears the deadlines
// net/http had set on the connection, so nothing bounds a write by default. A
// relay that stays connected but stops reading fills the socket buffers and
// blocks that write indefinitely — and a blocked write cannot be interrupted by
// cancelling the context, so the handler would never reach its deferred
// teardown. This is a var so tests can lower it.
var wsWriteTimeout = 30 * time.Second

// Keepalive settings.
//
// A subscribeRepos stream can be silent for a long time — an idle PDS emits
// nothing at all — and while it is silent nothing on the wire holds the
// connection open. Middleboxes drop idle websockets, and a consumer's liveness
// check only resets when it hears a pong, so a quiet host looks dead to both.
// The handler therefore pings on an interval, and treats a peer that has
// stopped answering as gone.
//
// These are vars so tests can lower them.
var (
	wsPingInterval = 30 * time.Second
	wsPongTimeout  = 90 * time.Second
)

// streamConn is a stream's connection. The events go out here, several in one
// write, and the websocket package writes only its control frames to it.
type streamConn struct {
	net.Conn

	// mu keeps control frames out of the middle of an event, and their deadline
	// from an event that is stuck.
	mu     sync.Mutex
	failed error // no more may be written: it would continue a broken message, or follow a close

	messages net.Buffers // those being written, empty between writes
}

// streamHijacker gives the websocket package the connection as a streamConn.
type streamHijacker struct {
	http.ResponseWriter
	conn *streamConn
}

func (h streamHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := http.NewResponseController(h.ResponseWriter).Hijack()
	h.conn.Conn = conn
	return h.conn, rw, err
}

// Write is for the websocket package, which writes a control frame at once.
func (c *streamConn) Write(b []byte) (n int, err error) {
	const finalClose = 0x88
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failed != nil {
		return 0, c.failed
	}
	n, err = c.Conn.Write(b)
	if c.failed = err; err == nil && len(b) > 0 && b[0] == finalClose {
		c.failed = websocket.ErrCloseSent
	}
	return n, err
}

func (c *streamConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Conn.SetWriteDeadline(t)
}

// send writes the events, in one system call if the connection takes them all.
// Each has wsWriteTimeout to go out.
func (c *streamConn) send(events ...*firehose.Event) error {
	messages := c.messages[:0]
	for _, evt := range events {
		m, err := evt.Message()
		if errors.Is(err, firehose.ErrUnknownEvent) {
			continue // for the caller to log
		} else if err != nil {
			return fmt.Errorf("encoding event frame: %w", err)
		}
		messages = append(messages, m)
	}
	c.messages = messages

	c.mu.Lock()
	defer c.mu.Unlock()
	for c.failed == nil && len(messages) > 0 {
		left := len(messages)
		if c.failed = c.Conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout)); c.failed != nil {
			break
		}
		// WriteTo takes what is written out of messages.
		_, c.failed = messages.WriteTo(c.Conn)
		if errors.Is(c.failed, os.ErrDeadlineExceeded) && len(messages) < left {
			c.failed = nil // slow, but it moves
		}
	}
	if c.failed != nil {
		return fmt.Errorf("writing event frames: %w", c.failed)
	}
	return nil
}

// relayLevel is the level for an error of a relay's connection: info if the relay has left,
// as every one does now and then, and level otherwise. A close with a code for something
// that went wrong, a relay that has stopped reading and one that no longer answers aren't
// that.
func relayLevel(level slog.Level, err error) slog.Level {
	left := connectionClosed(err) || errors.Is(err, websocket.ErrCloseSent)
	if e := new(websocket.CloseError); errors.As(err, &e) {
		switch e.Code {
		case websocket.CloseNormalClosure, websocket.CloseGoingAway, websocket.CloseNoStatusReceived, websocket.CloseAbnormalClosure:
			left = true
		}
	}
	if left {
		return slog.LevelInfo
	}
	return level
}

// errorEvent is an error frame (op -1) naming a lexicon error, which is how a
// stream reports that it will not serve the request at all.
func errorEvent(name, message string) *firehose.Event {
	return &firehose.Event{Error: &firehose.ErrorFrame{Error: name, Message: message}}
}

// infoEvent builds an #info message. Message is omitted when empty. The stream
// continues normally afterwards — this is a notice, not a refusal — which is why
// it is a message frame rather than an error frame.
func infoEvent(name, message string) *firehose.Event {
	body := &comatproto.SyncSubscribeRepos_Info{Name: name}
	if message != "" {
		body.Message = gt.Some(message)
	}
	return &firehose.Event{RepoInfo: body}
}

// relayStreams owns connections hijacked by subscribeRepos. Admission and
// shutdown share the mutex so a late upgrade cannot escape the drain.
type relayStreams struct {
	mu       sync.Mutex
	active   map[*websocket.Conn]context.CancelFunc
	handlers sync.WaitGroup
	deadline time.Time // nonzero once shutdown begins
}

func (r *relayStreams) shutdown(ctx context.Context) {
	r.mu.Lock()
	r.deadline, _ = ctx.Deadline()
	for _, cancel := range r.active {
		cancel()
	}
	r.mu.Unlock()

	done := make(chan struct{})
	go func() {
		r.handlers.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		// A blocked frame write does not observe context cancellation. Closing
		// its socket interrupts it without waiting for the normal write timeout.
		r.mu.Lock()
		for conn := range r.active {
			_ = conn.Close()
		}
		r.mu.Unlock()
	}
}

func (s *Server) handleSyncSubscribeRepos(e echo.Context) error {
	streams := &s.relayStreams
	streams.mu.Lock()
	if !streams.deadline.IsZero() {
		streams.mu.Unlock()
		return e.NoContent(http.StatusServiceUnavailable)
	}
	streams.handlers.Add(1)
	streams.mu.Unlock()
	defer streams.handlers.Done()

	ctx, cancel := context.WithCancel(e.Request().Context())
	defer cancel()

	logger := s.logger.With("component", "subscribe-repos-websocket")

	upgrader := websocket.Upgrader{
		ReadBufferSize: 1 << 10, WriteBufferSize: 1 << 10,
		// The stream is public: a page of any origin may read it.
		CheckOrigin: func(*http.Request) bool { return true },
		Error: func(_ http.ResponseWriter, r *http.Request, status int, reason error) {
			if !websocket.IsWebSocketUpgrade(r) {
				status = http.StatusUpgradeRequired
				e.Response().Header().Set("Upgrade", "websocket")
			}
			_ = xrpc.Fail(e, status, "InvalidRequest", reason.Error())
		},
	}
	stream := new(streamConn)
	conn, err := upgrader.Upgrade(streamHijacker{e.Response().Writer, stream}, e.Request(), e.Response().Header())
	if err != nil {
		if e.Response().Committed {
			return nil // a bad handshake, and Error has answered it
		}
		logger.Error("unable to establish websocket with relay", "error", err)
		return err
	}
	streams.mu.Lock()
	stopping := !streams.deadline.IsZero()
	if streams.active == nil {
		streams.active = make(map[*websocket.Conn]context.CancelFunc)
	}
	streams.active[conn] = cancel
	streams.mu.Unlock()
	defer func() {
		streams.mu.Lock()
		delete(streams.active, conn)
		streams.mu.Unlock()
	}()

	ident := e.RealIP() + "-" + e.Request().UserAgent()
	logger = logger.With("ident", ident)
	logger.Info("new connection established")

	// Upgrade hijacks the connection, so net/http will never close it for us.
	// Send a close frame first: a bare TCP close is indistinguishable from a
	// crash on the peer's side — the relay logs it as "close 1006 (abnormal
	// closure)" — which turns a routine teardown into an apparent outage.
	// The close frame says why the stream ended: going away by default, or
	// a policy violation naming the error after an error frame, as the
	// reference's xrpc-server closes (CloseCode.Policy, the error name).
	closeCode, closeReason := websocket.CloseGoingAway, ""
	defer func() {
		deadline := time.Now().Add(wsWriteTimeout)
		streams.mu.Lock()
		if !streams.deadline.IsZero() && streams.deadline.Before(deadline) {
			deadline = streams.deadline
		}
		streams.mu.Unlock()
		if err := conn.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(closeCode, closeReason),
			deadline); err != nil && !errors.Is(err, websocket.ErrCloseSent) {
			logger.Log(ctx, relayLevel(slog.LevelWarn, err), "error sending websocket close frame", "error", err)
		}
		if err := conn.Close(); err != nil {
			logger.Warn("error closing websocket", "error", err)
		}
	}()
	if stopping {
		// The upgrade raced shutdown. Send the close frame, but do not start
		// a subscription after the active streams were cancelled.
		return nil
	}

	// A subscribeRepos stream can be silent for minutes: an idle PDS emits
	// nothing at all. Two things follow, and both are handled here.
	//
	// First, the handler must keep the connection observably alive. A websocket
	// carrying no traffic in either direction gets dropped by middleboxes, and a
	// consumer reads the silence as a dead host. The send loop pings on
	// wsPingInterval below.
	//
	// Second, the handler must notice a peer that has stopped answering. The
	// read deadline is refreshed by anything the peer sends — pong, ping or data
	// — and our own pings guarantee a live peer answers within one interval, so
	// silence for wsPongTimeout means the peer is gone even though TCP has not
	// noticed. A half-open connection (no FIN) produces no read error of its own,
	// so without this the handler would sit on a dead socket indefinitely.
	if err := conn.SetReadDeadline(time.Now().Add(wsPongTimeout)); err != nil {
		return err
	}
	conn.SetPongHandler(func(string) error {
		return conn.SetReadDeadline(time.Now().Add(wsPongTimeout))
	})
	// Answer a close with its own code and reason, as the reference does.
	conn.SetCloseHandler(func(code int, reason string) error {
		_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason), time.Now().Add(wsWriteTimeout))
		return nil
	})
	// Mirrors the ping handler indigo's own relay uses downstream: keep
	// answering pings, and treat transient write failures as survivable rather
	// than tearing the stream down on a moment's contention.
	conn.SetPingHandler(func(message string) error {
		if err := conn.SetReadDeadline(time.Now().Add(wsPongTimeout)); err != nil {
			return err
		}
		err := conn.WriteControl(websocket.PongMessage, []byte(message),
			time.Now().Add(wsWriteTimeout))
		if errors.Is(err, websocket.ErrCloseSent) {
			return nil
		}
		if e, ok := err.(net.Error); ok && e.Temporary() {
			return nil
		}
		return err
	})

	// The reference checks the parameters after the upgrade, and answers bad
	// ones with an error frame. Going live instead would hand the consumer a
	// stream that skips everything between its real position and now.
	params, err := xrpc.GetParams(e, "com.atproto.sync.subscribeRepos")
	if err != nil {
		name, message := "InvalidRequest", err.Error()
		if xe := new(xrpc.Error); errors.As(err, &xe) {
			name, message = xe.Name, xe.Message
		}
		logger.Warn("invalid parameters", "query", e.Request().URL.RawQuery, "error", err)
		if err := stream.send(errorEvent(name, message)); err != nil {
			logger.Log(ctx, relayLevel(slog.LevelError, err), "error writing invalid parameters frame", "error", err)
		}
		closeCode, closeReason = websocket.ClosePolicyViolation, name
		return nil
	}
	var since *int64
	if n, ok := params.LookupInt("cursor"); ok {
		cursor := int64(n)
		since = &cursor
		logger.Info("subscribing with cursor", "cursor", cursor)
	}

	// Report a cursor behind the retained window before playback silently skips
	// the missing range. The reference PDS emits the same OutdatedCursor #info
	// advisory based on its wall-clock backfill limit; asking the store for its
	// actual retained floor avoids a second, drifting definition of that limit.
	//
	// Do not reject a cursor above the retained tip. Unlike the reference PDS,
	// Cocoon's sequence space can move backwards when its event table is reset or
	// restored. Indigo's relay responds to FutureCursor by marking the host idle;
	// it does not reset the persisted cursor. Keeping the subscription live lets
	// Cocoon broadcast new events below that stale cursor and recover ingestion.
	// An empty store likewise carries no notice: it means this host has not
	// started sequencing, not that the consumer's cursor is invalid.
	if since != nil && s.evtpersister != nil {
		if oldest, newest, ok, err := s.evtpersister.EventSeqRange(ctx); err != nil {
			// The replay needs the same store. Let the consumer reconnect
			// rather than guess where its cursor lies.
			logger.Error("unable to read retained event range", "error", err)
			return err
		} else if !ok || *since > newest {
			// Every event from here on is new to this consumer, whatever its
			// seq: join at the tip (0 when the store is empty).
			since = &newest
		} else if *since+1 < oldest {
			// The consumer asked for events we have already pruned. The
			// precise question is whether its *next* event still exists: it
			// has seen everything up to `since`, so it needs `since+1`
			// onward, and if `since+1` is below our floor then the events in
			// [since+1, oldest) are gone. A cursor at exactly oldest-1 is
			// therefore not behind at all — it needs `oldest`, which we still
			// hold — and warning there would be a false alarm that grows
			// likelier as retention trims the bottom of the range.
			//
			// (The reference PDS warns when the next needed event is older
			// than a wall-clock backfill limit, which fires while the event
			// is still present. Keying off the retained floor instead warns
			// only once the event is genuinely unservable.)
			//
			// Cursor 0 asks for everything, and seqs do not start at 1 here, so
			// it is only behind if something was pruned. Any other cursor below
			// the floor came from an event that this database doesn't have.
			all := false
			if *since <= 0 {
				if all, err = s.evtpersister.holdsFirstEvent(ctx, oldest); err != nil {
					logger.Error("unable to read the first event seq", "error", err)
				}
			}
			// Playback will serve from the oldest retained event, silently
			// skipping the gap; the info frame is how the consumer learns
			// that happened.
			if !all {
				logger.Warn("cursor is older than the oldest retained event",
					"cursor", *since, "oldest", oldest)
				if err := stream.send(infoEvent("OutdatedCursor",
					"Requested cursor exceeded limit. Possibly missing events")); err != nil {
					logger.Log(ctx, relayLevel(slog.LevelError, err), "error writing outdated cursor frame", "error", err)
					return nil // there is nobody to answer
				}
				metrics.RelaySends.WithLabelValues("OutdatedCursor").Inc()
			}
		}
	}

	metrics.RelaysConnected.Inc()
	defer func() {
		metrics.RelaysConnected.Dec()
	}()

	evts, evtManCancel, err := s.evtman.SubscribeBatches(ctx, ident, func(evt *firehose.Event) bool {
		return true
	}, since)
	if err != nil {
		return err
	}
	defer evtManCancel()

	// Reading handles the client's control frames, and fails once it is gone.
	// NextReader skips what else it sends: ReadMessage would hold all of a
	// message in memory, of any size and from anyone.
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			default:
				if _, _, err := conn.NextReader(); err != nil {
					logger.Log(ctx, relayLevel(slog.LevelWarn, err), "websocket error", "error", err)
					cancel()
					return
				}
			}
		}
	}()

	ping := time.NewTicker(wsPingInterval)
	defer ping.Stop()
	sent := make(map[string]float64) // of a batch, by type

forward:
	for {
		select {
		case <-ctx.Done():
			// The relay went away. The send loop cannot wait on the event
			// channel alone: cancelling this context closes nothing, so
			// evtManCancel — whose defer runs below, in this goroutine — would
			// never run and the subscription would never be retired.
			break forward
		case <-ping.C:
			// Keep the stream observably alive; see the keepalive comment above.
			// A failed ping is not itself fatal — the read deadline is what
			// reaps a peer that has stopped answering, and a momentary write
			// failure should not tear down an otherwise healthy stream.
			if err := conn.WriteControl(websocket.PingMessage, nil,
				time.Now().Add(wsWriteTimeout)); err != nil {
				logger.Warn("error pinging relay", "error", err)
			}
		case batch, ok := <-evts:
			if !ok {
				// The event manager retired this subscription (e.g. a slow
				// consumer); no further events will arrive.
				break forward
			}

			if err := stream.send(batch...); err != nil {
				logger.Log(ctx, relayLevel(slog.LevelError, err), "error writing message to relay", "error", err)
				break forward
			}
			clear(sent)
			for _, evt := range batch {
				if msgType, ok := evt.MsgType(); ok {
					sent[msgType]++
				} else {
					logger.Warn("unrecognized event kind")
				}
			}
			for msgType, n := range sent {
				metrics.RelaySends.WithLabelValues(msgType).Add(n)
			}
			if last := batch[len(batch)-1]; last.Error != nil {
				// An error frame ends the stream.
				closeCode, closeReason = websocket.ClosePolicyViolation, last.Error.Error
				break forward
			}
		}
	}

	return nil
}
