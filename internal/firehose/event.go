// Portions copied or ported from indigo (MIT); see third_party/indigo/LICENSE.

// Package firehose is cocoon's com.atproto.sync.subscribeRepos event stream:
// the event union, its wire frames, its stored form, and the broadcaster that
// fans events out to connected relays.
//
// It replaces indigo's events package. The event bodies are atmos's generated
// comatproto types; the frame layout and the broadcaster's semantics are
// copied from indigo so that relays see the same bytes and the same behaviour.
package firehose

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"log/slog"

	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/atmos/cbor"
)

// Frame header op values, as in the event-stream spec.
const (
	OpError   = -1
	OpMessage = 1
)

// Event is one subscribeRepos stream event. Exactly one of the pointer fields
// is set.
type Event struct {
	Error        *ErrorFrame
	RepoCommit   *comatproto.SyncSubscribeRepos_Commit
	RepoSync     *comatproto.SyncSubscribeRepos_Sync
	RepoIdentity *comatproto.SyncSubscribeRepos_Identity
	RepoAccount  *comatproto.SyncSubscribeRepos_Account
	RepoInfo     *comatproto.SyncSubscribeRepos_Info

	// Preserialized caches the complete wire frame once the broadcaster has
	// encoded it, so every subscriber writes the same bytes.
	Preserialized []byte
	// message is Preserialized and the WebSocket header before it.
	message []byte
}

// ErrorFrame is the body of an op -1 frame. Message is always written, even
// when empty, matching indigo's cbor-gen encoding.
type ErrorFrame struct {
	Error   string
	Message string
}

// Sequence returns the event's seq, or -1 for events that carry none.
func (e *Event) Sequence() int64 {
	switch {
	case e == nil:
		return -1
	case e.RepoCommit != nil:
		return e.RepoCommit.Seq
	case e.RepoSync != nil:
		return e.RepoSync.Seq
	case e.RepoIdentity != nil:
		return e.RepoIdentity.Seq
	case e.RepoAccount != nil:
		return e.RepoAccount.Seq
	default:
		return -1
	}
}

// MsgType returns the frame's message type ("#commit", ...), or "" for an
// error frame. ok is false for an event with nothing set.
func (e *Event) MsgType() (string, bool) {
	switch {
	case e.Error != nil:
		return "", true
	case e.RepoCommit != nil:
		return "#commit", true
	case e.RepoSync != nil:
		return "#sync", true
	case e.RepoIdentity != nil:
		return "#identity", true
	case e.RepoAccount != nil:
		return "#account", true
	case e.RepoInfo != nil:
		return "#info", true
	default:
		return "", false
	}
}

// ErrUnknownEvent is returned for an event with no body set.
var ErrUnknownEvent = fmt.Errorf("unrecognized event kind")

// AppendFrame appends the event's complete wire frame (header then body).
func (e *Event) AppendFrame(buf []byte) ([]byte, error) {
	switch {
	case e.Error != nil:
		buf = AppendHeader(buf, OpError, "")
		return e.Error.AppendCBOR(buf), nil
	case e.RepoCommit != nil:
		return e.RepoCommit.AppendCBOR(AppendHeader(buf, OpMessage, "#commit"))
	case e.RepoSync != nil:
		return e.RepoSync.AppendCBOR(AppendHeader(buf, OpMessage, "#sync"))
	case e.RepoIdentity != nil:
		return e.RepoIdentity.AppendCBOR(AppendHeader(buf, OpMessage, "#identity"))
	case e.RepoAccount != nil:
		return e.RepoAccount.AppendCBOR(AppendHeader(buf, OpMessage, "#account"))
	case e.RepoInfo != nil:
		return e.RepoInfo.AppendCBOR(AppendHeader(buf, OpMessage, "#info"))
	default:
		return nil, ErrUnknownEvent
	}
}

// Preserialize encodes the frame into Preserialized if it is not already.
func (e *Event) Preserialize() error {
	if e.Preserialized != nil {
		return nil
	}
	b, err := e.AppendFrame(make([]byte, maxMessageHeader))
	if err != nil {
		return err
	}
	e.message, e.Preserialized = asMessage(b), b[maxMessageHeader:]
	return nil
}

// Message returns the event's frame as a WebSocket message: a binary one in one
// piece, not masked, as it comes from a server.
func (e *Event) Message() ([]byte, error) {
	if e.message != nil {
		return e.message, nil
	}
	b, err := e.AppendFrame(make([]byte, maxMessageHeader))
	if err != nil {
		return nil, err
	}
	return asMessage(b), nil
}

const maxMessageHeader = 10

// asMessage writes the header before the payload in b, which starts at
// maxMessageHeader, and returns the message (RFC 6455, section 5.2).
func asMessage(b []byte) []byte {
	const finalBinary = 0x82
	n := len(b) - maxMessageHeader
	switch {
	case n < 126:
		b = b[8:]
		b[0], b[1] = finalBinary, byte(n)
	case n < 1<<16:
		b = b[6:]
		b[0], b[1] = finalBinary, 126
		binary.BigEndian.PutUint16(b[2:], uint16(n))
	default:
		b[0], b[1] = finalBinary, 127
		binary.BigEndian.PutUint64(b[2:], uint64(n))
	}
	return b
}

// withBlocksOnce returns the preserialized event with its blocks, most of a
// commit, as a part of the frame. So they are in memory once while it waits for
// consumers. e isn't changed: others may be reading it.
func (e *Event) withBlocksOnce() *Event {
	if e.RepoCommit == nil || len(e.RepoCommit.Blocks) == 0 {
		return e
	}
	blocks := e.RepoCommit.Blocks
	at := bytes.Index(e.Preserialized, blocks)
	if at < 0 {
		return e
	}
	commit := *e.RepoCommit
	commit.Blocks = e.Preserialized[at : at+len(blocks) : at+len(blocks)]
	return &Event{RepoCommit: &commit, Preserialized: e.Preserialized, message: e.message}
}

// AppendHeader appends a frame header in the byte layout indigo's cbor-gen
// EventHeader produces: DAG-CBOR key order puts "t" before "op", and an empty
// message type is omitted entirely.
func AppendHeader(buf []byte, op int64, msgType string) []byte {
	if msgType == "" {
		buf = cbor.AppendMapHeader(buf, 1)
	} else {
		buf = cbor.AppendMapHeader(buf, 2)
		buf = cbor.AppendTextKey(buf, "t")
		buf = cbor.AppendText(buf, msgType)
	}
	buf = cbor.AppendTextKey(buf, "op")
	return cbor.AppendInt(buf, op)
}

// AppendCBOR appends the error body: {error, message}, both always present.
func (f *ErrorFrame) AppendCBOR(buf []byte) []byte {
	buf = cbor.AppendMapHeader(buf, 2)
	buf = cbor.AppendTextKey(buf, "error")
	buf = cbor.AppendText(buf, f.Error)
	buf = cbor.AppendTextKey(buf, "message")
	return cbor.AppendText(buf, f.Message)
}

// Stored event type names, as written to event_records.type.
const (
	TypeCommit   = "commit"
	TypeSync     = "sync"
	TypeIdentity = "identity"
	TypeAccount  = "account"
)

// MarshalStored returns the event's stored type name, its DID, and the body
// bytes persisted in event_records.data. Only the four sequenced kinds are
// storable.
func (e *Event) MarshalStored() (typ, did string, data []byte, err error) {
	switch {
	case e.RepoCommit != nil:
		data, err = e.RepoCommit.MarshalCBOR()
		return TypeCommit, e.RepoCommit.Repo, data, err
	case e.RepoSync != nil:
		data, err = e.RepoSync.MarshalCBOR()
		return TypeSync, e.RepoSync.DID, data, err
	case e.RepoIdentity != nil:
		data, err = e.RepoIdentity.MarshalCBOR()
		return TypeIdentity, e.RepoIdentity.DID, data, err
	case e.RepoAccount != nil:
		data, err = e.RepoAccount.MarshalCBOR()
		return TypeAccount, e.RepoAccount.DID, data, err
	default:
		return "", "", nil, fmt.Errorf("unknown event type")
	}
}

// SetSeq sets the seq on a sequenced event. It reports false for kinds that
// carry no seq.
func (e *Event) SetSeq(seq int64) bool {
	switch {
	case e.RepoCommit != nil:
		e.RepoCommit.Seq = seq
	case e.RepoSync != nil:
		e.RepoSync.Seq = seq
	case e.RepoIdentity != nil:
		e.RepoIdentity.Seq = seq
	case e.RepoAccount != nil:
		e.RepoAccount.Seq = seq
	default:
		return false
	}
	return true
}

// UnmarshalStored decodes a stored event body of the given type.
func UnmarshalStored(typ string, data []byte) (*Event, error) {
	switch typ {
	case TypeCommit:
		evt := &comatproto.SyncSubscribeRepos_Commit{}
		if err := evt.UnmarshalCBOR(data); err != nil {
			// Older cocoon wrote blob refs atmos cannot represent (a CIDv0,
			// or a CIDv1 with another codec) into the deprecated `blobs`
			// list. Replay such a row without those entries, as the write
			// path now omits them; every other field stays strict.
			cleaned, dropped, serr := dropUnrepresentableBlobs(data)
			if serr != nil || dropped == 0 {
				return nil, err
			}
			evt = &comatproto.SyncSubscribeRepos_Commit{}
			if err2 := evt.UnmarshalCBOR(cleaned); err2 != nil {
				return nil, err
			}
			slog.Warn("replaying stored #commit without blob links atmos cannot represent",
				"repo", evt.Repo, "rev", evt.Rev, "seq", evt.Seq, "dropped", dropped)
		}
		return &Event{RepoCommit: evt}, nil
	case TypeSync:
		evt := &comatproto.SyncSubscribeRepos_Sync{}
		if err := evt.UnmarshalCBOR(data); err != nil {
			return nil, err
		}
		return &Event{RepoSync: evt}, nil
	case TypeIdentity:
		evt := &comatproto.SyncSubscribeRepos_Identity{}
		if err := evt.UnmarshalCBOR(data); err != nil {
			return nil, err
		}
		return &Event{RepoIdentity: evt}, nil
	case TypeAccount:
		evt := &comatproto.SyncSubscribeRepos_Account{}
		if err := evt.UnmarshalCBOR(data); err != nil {
			return nil, err
		}
		return &Event{RepoAccount: evt}, nil
	default:
		return nil, fmt.Errorf("unknown event type: %s", typ)
	}
}

// dropUnrepresentableBlobs rewrites a stored #commit body, removing from its
// top-level `blobs` array every CID link atmos cannot parse. It returns the
// rewritten body and how many links it removed. It changes nothing else; a
// malformed body is an error.
func dropUnrepresentableBlobs(data []byte) ([]byte, int, error) {
	n, pos, err := cbor.ReadMapHeader(data, 0)
	if err != nil {
		return nil, 0, err
	}
	for range n {
		ks, ke, p, err := cbor.ReadTextKey(data, pos)
		if err != nil {
			return nil, 0, err
		}
		pos = p
		if string(data[ks:ke]) != "blobs" {
			// Blob links are the only tolerated field; anything else
			// atmos cannot skip still fails the row.
			if pos, err = cbor.SkipValue(data, pos); err != nil {
				return nil, 0, err
			}
			continue
		}
		arrStart := pos
		count, p, err := cbor.ReadArrayHeader(data, pos)
		if err != nil {
			return nil, 0, err
		}
		pos = p
		var kept [][]byte
		dropped := 0
		for range count {
			if len(data)-pos < 2 || data[pos] != 0xd8 || data[pos+1] != 0x2a {
				return nil, 0, fmt.Errorf("blobs entry is not a CID link")
			}
			raw, end, err := cbor.ReadBytesNoCopy(data, pos+2)
			if err != nil {
				return nil, 0, err
			}
			if len(raw) == 0 || raw[0] != 0 {
				return nil, 0, fmt.Errorf("blobs entry has no CID multibase prefix")
			}
			if _, err := cbor.ParseCIDBytes(raw[1:]); err == nil {
				kept = append(kept, data[pos:end])
			} else {
				dropped++
			}
			pos = end
		}
		out := append([]byte(nil), data[:arrStart]...)
		out = cbor.AppendArrayHeader(out, uint64(len(kept)))
		out = append(out, bytes.Join(kept, nil)...)
		return append(out, data[pos:]...), dropped, nil
	}
	return data, 0, nil
}
