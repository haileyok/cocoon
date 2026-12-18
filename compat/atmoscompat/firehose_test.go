package atmoscompat

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	comatproto "github.com/bluesky-social/indigo/api/atproto"
	"github.com/bluesky-social/indigo/events"
	lexutil "github.com/bluesky-social/indigo/lex/util"
	indigomodels "github.com/bluesky-social/indigo/models"
	"github.com/ipfs/go-cid"
	acomatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/atmos/api/lextypes"
	"github.com/jcalabro/gt"
	"github.com/multiformats/go-multihash"

	"github.com/haileyok/cocoon/internal/firehose"
)

// Step 6 replaced indigo's events package with internal/firehose. These tests
// hold the replacement to indigo's behaviour: the frames on the wire, the
// bytes stored in event_records, and the broadcaster's delivery semantics.

// eventPair is one event built twice, independently: once with indigo's
// structs (the old code) and once with atmos's (the new code).
type eventPair struct {
	name   string
	indigo *events.XRPCStreamEvent
	atmos  *firehose.Event
	// blocksDiffer pins the one accepted difference: atmos always writes
	// `blocks`, indigo omits it when empty.
	blocksDiffer bool
	// replayAs, when set, is the indigo event the new code reproduces
	// instead of indigo: blob links atmos cannot represent (legacy CIDv0
	// refs, CIDv1 with another codec) that older cocoon stored in the
	// deprecated #commit `blobs` list are dropped on replay, as the write
	// path omits them. Relays ignore `blobs`.
	replayAs *events.XRPCStreamEvent
}

// want is the indigo event the new code must match.
func (p eventPair) want() *events.XRPCStreamEvent {
	if p.replayAs != nil {
		return p.replayAs
	}
	return p.indigo
}

func ptr[T any](v T) *T { return &v }

func eventPairs() []eventPair {
	c1, c2, c3 := dagCID([]byte("commit")), dagCID([]byte("data")), dagCID([]byte("rec"))
	c4, blob := dagCID([]byte("old")), rawCID([]byte("blob"))
	il := func(c cid.Cid) lexutil.LexLink { return lexutil.LexLink(c) }
	al := func(c cid.Cid) lextypes.LexCIDLink { return lextypes.LexCIDLink{Link: c.String()} }
	car := []byte{0x0a, 0xa1, 0x65, 0x72, 0x6f, 0x6f, 0x74, 0x73} // opaque bytes; only the framing matters

	var out []eventPair
	commit := func(name string, since *string, prevData bool, blocks []byte, blobs bool, tooBig, rebase bool) {
		ic := &comatproto.SyncSubscribeRepos_Commit{
			Repo: "did:plc:abc", Rev: "3l3qo2vutsw2b", Seq: 1234, Time: "2026-12-15T00:00:00.000Z",
			Commit: il(c1), Blocks: blocks, Since: since, TooBig: tooBig, Rebase: rebase,
			Ops: []*comatproto.SyncSubscribeRepos_RepoOp{
				{Action: "create", Path: "app.bsky.feed.post/3l3qo2vutsw2c", Cid: ptr(il(c3))},
				{Action: "update", Path: "app.bsky.feed.post/3l3qo2vutsw2d", Cid: ptr(il(c3)), Prev: ptr(il(c4))},
				{Action: "delete", Path: "app.bsky.feed.post/3l3qo2vutsw2e", Prev: ptr(il(c4))},
			},
			Blobs: []lexutil.LexLink{},
		}
		ac := &acomatproto.SyncSubscribeRepos_Commit{
			Repo: "did:plc:abc", Rev: "3l3qo2vutsw2b", Seq: 1234, Time: "2026-12-15T00:00:00.000Z",
			Commit: al(c1), Blocks: blocks, TooBig: tooBig, Rebase: rebase,
			Ops: []acomatproto.SyncSubscribeRepos_RepoOp{
				{Action: "create", Path: "app.bsky.feed.post/3l3qo2vutsw2c", CID: gt.Some(al(c3))},
				{Action: "update", Path: "app.bsky.feed.post/3l3qo2vutsw2d", CID: gt.Some(al(c3)), Prev: gt.Some(al(c4))},
				{Action: "delete", Path: "app.bsky.feed.post/3l3qo2vutsw2e", Prev: gt.Some(al(c4))},
			},
		}
		if since != nil {
			ac.Since = gt.Some(*since)
		}
		if prevData {
			ic.PrevData = ptr(il(c2))
			ac.PrevData = gt.Some(al(c2))
		}
		if blobs {
			ic.Blobs = []lexutil.LexLink{il(blob)}
			ac.Blobs = []lextypes.LexCIDLink{al(blob)}
		}
		out = append(out, eventPair{name: name, indigo: &events.XRPCStreamEvent{RepoCommit: ic},
			atmos: &firehose.Event{RepoCommit: ac}, blocksDiffer: len(blocks) == 0})
	}
	commit("commit", ptr("3l3qo2vutsw2a"), true, car, false, false, false)
	commit("commit-blobs", ptr("3l3qo2vutsw2a"), true, car, true, false, false)
	commit("commit-null-since", nil, true, car, false, false, false)
	commit("commit-no-prevdata", ptr("3l3qo2vutsw2a"), false, car, false, false, false)
	commit("commit-flags", nil, false, car, false, true, true)
	commit("commit-empty-blocks", nil, true, nil, false, false, false)

	// Legacy blob refs atmos cannot represent: stored by the old code, dropped
	// on replay.
	{
		h := mustMH([]byte("legacy blob"))
		v0, pb := cid.NewCidV0(h), cid.NewCidV1(cid.DagProtobuf, h)
		mk := func(blobs ...cid.Cid) *comatproto.SyncSubscribeRepos_Commit {
			ic := &comatproto.SyncSubscribeRepos_Commit{
				Repo: "did:plc:abc", Rev: "3l3qo2vutsw2b", Seq: 1235, Time: "2026-12-15T00:00:00.000Z",
				Commit: il(c1), Blocks: car, Since: ptr("3l3qo2vutsw2a"), PrevData: ptr(il(c2)),
				Ops:   []*comatproto.SyncSubscribeRepos_RepoOp{{Action: "delete", Path: "app.bsky.feed.post/3l3qo2vutsw2e", Prev: ptr(il(c4))}},
				Blobs: []lexutil.LexLink{},
			}
			for _, b := range blobs {
				ic.Blobs = append(ic.Blobs, il(b))
			}
			return ic
		}
		ac := &acomatproto.SyncSubscribeRepos_Commit{
			Repo: "did:plc:abc", Rev: "3l3qo2vutsw2b", Seq: 1235, Time: "2026-12-15T00:00:00.000Z",
			Commit: al(c1), Blocks: car, Since: gt.Some("3l3qo2vutsw2a"), PrevData: gt.Some(al(c2)),
			Ops:   []acomatproto.SyncSubscribeRepos_RepoOp{{Action: "delete", Path: "app.bsky.feed.post/3l3qo2vutsw2e", Prev: gt.Some(al(c4))}},
			Blobs: []lextypes.LexCIDLink{al(blob)},
		}
		out = append(out, eventPair{name: "commit-legacy-blobs",
			indigo:   &events.XRPCStreamEvent{RepoCommit: mk(v0, blob, pb)},
			atmos:    &firehose.Event{RepoCommit: ac},
			replayAs: &events.XRPCStreamEvent{RepoCommit: mk(blob)}})
	}

	out = append(out,
		eventPair{name: "sync",
			indigo: &events.XRPCStreamEvent{RepoSync: &comatproto.SyncSubscribeRepos_Sync{Did: "did:plc:abc", Rev: "3l3qo2vutsw2b", Seq: 7, Time: "t", Blocks: car}},
			atmos:  &firehose.Event{RepoSync: &acomatproto.SyncSubscribeRepos_Sync{DID: "did:plc:abc", Rev: "3l3qo2vutsw2b", Seq: 7, Time: "t", Blocks: car}}},
		eventPair{name: "identity-handle",
			indigo: &events.XRPCStreamEvent{RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{Did: "did:plc:abc", Handle: ptr("alice.test"), Seq: 8, Time: "t"}},
			atmos:  &firehose.Event{RepoIdentity: &acomatproto.SyncSubscribeRepos_Identity{DID: "did:plc:abc", Handle: gt.Some("alice.test"), Seq: 8, Time: "t"}}},
		eventPair{name: "identity-no-handle",
			indigo: &events.XRPCStreamEvent{RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{Did: "did:plc:abc", Seq: 9, Time: "t"}},
			atmos:  &firehose.Event{RepoIdentity: &acomatproto.SyncSubscribeRepos_Identity{DID: "did:plc:abc", Seq: 9, Time: "t"}}},
		eventPair{name: "account-active",
			indigo: &events.XRPCStreamEvent{RepoAccount: &comatproto.SyncSubscribeRepos_Account{Did: "did:plc:abc", Active: true, Seq: 10, Time: "t"}},
			atmos:  &firehose.Event{RepoAccount: &acomatproto.SyncSubscribeRepos_Account{DID: "did:plc:abc", Active: true, Seq: 10, Time: "t"}}},
		eventPair{name: "account-takendown",
			indigo: &events.XRPCStreamEvent{RepoAccount: &comatproto.SyncSubscribeRepos_Account{Did: "did:plc:abc", Status: ptr("takendown"), Seq: 11, Time: "t"}},
			atmos:  &firehose.Event{RepoAccount: &acomatproto.SyncSubscribeRepos_Account{DID: "did:plc:abc", Status: gt.Some("takendown"), Seq: 11, Time: "t"}}},
		eventPair{name: "info-message",
			indigo: &events.XRPCStreamEvent{RepoInfo: &comatproto.SyncSubscribeRepos_Info{Name: "OutdatedCursor", Message: ptr("Requested cursor exceeded limit. Possibly missing events")}},
			atmos:  &firehose.Event{RepoInfo: &acomatproto.SyncSubscribeRepos_Info{Name: "OutdatedCursor", Message: gt.Some("Requested cursor exceeded limit. Possibly missing events")}}},
		eventPair{name: "info-no-message",
			indigo: &events.XRPCStreamEvent{RepoInfo: &comatproto.SyncSubscribeRepos_Info{Name: "OutdatedCursor"}},
			atmos:  &firehose.Event{RepoInfo: &acomatproto.SyncSubscribeRepos_Info{Name: "OutdatedCursor"}}},
		eventPair{name: "error-too-slow",
			indigo: &events.XRPCStreamEvent{Error: &events.ErrorFrame{Error: "ConsumerTooSlow"}},
			atmos:  &firehose.Event{Error: &firehose.ErrorFrame{Error: "ConsumerTooSlow"}}},
		eventPair{name: "error-message",
			indigo: &events.XRPCStreamEvent{Error: &events.ErrorFrame{Error: "FutureCursor", Message: "Cursor in the future."}},
			atmos:  &firehose.Event{Error: &firehose.ErrorFrame{Error: "FutureCursor", Message: "Cursor in the future."}}},
	)
	return out
}

// indigoFrame is the frame indigo's writeFrame produced: the cbor-gen header
// followed by the cbor-gen body, which is exactly XRPCStreamEvent.Serialize.
func indigoFrame(t *testing.T, evt *events.XRPCStreamEvent) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := evt.Serialize(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// decodeIndigo reads a frame back with indigo's consumer-side decoder.
func decodeIndigo(t *testing.T, frame []byte) *events.XRPCStreamEvent {
	t.Helper()
	var evt events.XRPCStreamEvent
	r := bytes.NewReader(frame)
	if err := evt.Deserialize(r); err != nil {
		t.Fatalf("indigo cannot decode frame: %v", err)
	}
	if r.Len() != 0 {
		t.Fatalf("indigo left %d trailing bytes", r.Len())
	}
	return &evt
}

// Full websocket frames for every event kind, error frames and #info frames
// match indigo's byte for byte, except the pinned empty-blocks difference,
// where indigo still decodes the new frame to the same event.
func TestFirehoseFrameParity(t *testing.T) {
	for _, p := range eventPairs() {
		t.Run(p.name, func(t *testing.T) {
			want := indigoFrame(t, p.want())
			if p.replayAs != nil && bytes.Equal(want, indigoFrame(t, p.indigo)) {
				t.Fatal("replayAs matches indigo; drop the excuse")
			}
			got, err := p.atmos.AppendFrame(nil)
			if err != nil {
				t.Fatal(err)
			}
			if p.blocksDiffer {
				if bytes.Equal(got, want) {
					t.Fatal("empty blocks now match indigo; drop the pinned difference")
				}
				if again := indigoFrame(t, decodeIndigo(t, got)); !bytes.Equal(again, want) {
					t.Fatalf("frames differ beyond blocks\n indigo=%x\n new   =%x", want, again)
				}
				return
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("frame differs\n indigo=%x\n new   =%x", want, got)
			}
			// The broadcaster's cached frame is the same bytes.
			if err := p.atmos.Preserialize(); err != nil || !bytes.Equal(p.atmos.Preserialized, want) {
				t.Fatalf("preserialized frame differs: %v", err)
			}
		})
	}
}

// The header is indigo's {t, op}, and an error frame's header is {op: -1}
// alone. These are spelled out so a regression names itself.
func TestFirehoseHeaderLayout(t *testing.T) {
	msg := firehose.AppendHeader(nil, firehose.OpMessage, "#commit")
	if want := []byte("\xa2\x61t\x67#commit\x62op\x01"); !bytes.Equal(msg, want) {
		t.Fatalf("message header = %x, want %x", msg, want)
	}
	errh := firehose.AppendHeader(nil, firehose.OpError, "")
	if want := []byte("\xa1\x62op\x20"); !bytes.Equal(errh, want) {
		t.Fatalf("error header = %x, want %x", errh, want)
	}
	body := (&firehose.ErrorFrame{Error: "ConsumerTooSlow"}).AppendCBOR(nil)
	if want := []byte("\xa2\x65error\x6fConsumerTooSlow\x67message\x60"); !bytes.Equal(body, want) {
		t.Fatalf("error body = %x, want %x (message must be present when empty)", body, want)
	}
}

// indigoStored is what the old persister wrote: the cbor-gen body.
func indigoStored(t *testing.T, evt *events.XRPCStreamEvent) []byte {
	t.Helper()
	var buf bytes.Buffer
	var err error
	switch {
	case evt.RepoCommit != nil:
		err = evt.RepoCommit.MarshalCBOR(&buf)
	case evt.RepoSync != nil:
		err = evt.RepoSync.MarshalCBOR(&buf)
	case evt.RepoIdentity != nil:
		err = evt.RepoIdentity.MarshalCBOR(&buf)
	case evt.RepoAccount != nil:
		err = evt.RepoAccount.MarshalCBOR(&buf)
	default:
		t.Fatal("not storable")
	}
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// indigoReadStored is the old persister's deserializeEvent.
func indigoReadStored(typ string, data []byte) (*events.XRPCStreamEvent, error) {
	r := bytes.NewReader(data)
	switch typ {
	case "commit":
		var e comatproto.SyncSubscribeRepos_Commit
		return &events.XRPCStreamEvent{RepoCommit: &e}, e.UnmarshalCBOR(r)
	case "sync":
		var e comatproto.SyncSubscribeRepos_Sync
		return &events.XRPCStreamEvent{RepoSync: &e}, e.UnmarshalCBOR(r)
	case "identity":
		var e comatproto.SyncSubscribeRepos_Identity
		return &events.XRPCStreamEvent{RepoIdentity: &e}, e.UnmarshalCBOR(r)
	case "account":
		var e comatproto.SyncSubscribeRepos_Account
		return &events.XRPCStreamEvent{RepoAccount: &e}, e.UnmarshalCBOR(r)
	}
	return nil, fmt.Errorf("unknown type %q", typ)
}

// Stored event bytes stay readable in both directions, so a downgrade reads
// what the new code wrote and the new code replays what the old code stored.
func TestFirehoseStoredBytesParity(t *testing.T) {
	for _, p := range eventPairs() {
		if p.indigo.Error != nil || p.indigo.RepoInfo != nil {
			continue // never stored
		}
		t.Run(p.name, func(t *testing.T) {
			old := indigoStored(t, p.indigo)
			typ, _, data, err := p.atmos.MarshalStored()
			if err != nil {
				t.Fatal(err)
			}

			// New writes, old reads (downgrade).
			back, err := indigoReadStored(typ, data)
			if err != nil {
				t.Fatalf("old code cannot read new %s row: %v", typ, err)
			}
			wantStored := indigoStored(t, p.want())
			if again := indigoStored(t, back); !bytes.Equal(again, wantStored) {
				t.Fatalf("old code reads a different event\n old=%x\n via new=%x", wantStored, again)
			}
			if !p.blocksDiffer && !bytes.Equal(data, wantStored) {
				t.Fatalf("stored bytes differ\n old=%x\n new=%x", old, data)
			}

			// Old writes, new reads (upgrade), and replays the frame indigo
			// would have sent.
			evt, err := firehose.UnmarshalStored(typ, old)
			if err != nil {
				t.Fatalf("new code cannot read old %s row: %v", typ, err)
			}
			frame, err := evt.AppendFrame(nil)
			if err != nil {
				t.Fatal(err)
			}
			want := indigoFrame(t, p.want())
			if p.blocksDiffer {
				frame = indigoFrame(t, decodeIndigo(t, frame))
			}
			if !bytes.Equal(frame, want) {
				t.Fatalf("replayed frame differs\n indigo=%x\n new   =%x", want, frame)
			}
		})
	}
}

// --- broadcaster differential ---------------------------------------------

// memStore is an in-memory event log driving both broadcasters the same way.
// Events are kept as stored bytes so each side replays its own decoding.
type memStore struct {
	mu   sync.Mutex
	seq  int64
	rows []memRow
	// onPlayback runs before each playback's query (seq -1) and before each
	// callback (the seq about to be delivered), with the playback's ordinal
	// (1 = first playback).
	onPlayback func(pass int, seq int64)
	passes     int
}

type memRow struct {
	seq  int64
	did  string
	kind string // "account" or "identity"
}

func (m *memStore) add(did, kind string) memRow {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	r := memRow{seq: m.seq, did: did, kind: kind}
	m.rows = append(m.rows, r)
	return r
}

func (m *memStore) since(since int64) []memRow {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []memRow
	for _, r := range m.rows {
		if r.seq > since {
			out = append(out, r)
		}
	}
	return out
}

func (m *memStore) pass() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.passes++
	return m.passes
}

// The indigo side.
type indigoMem struct {
	*memStore
	bcast func(*events.XRPCStreamEvent)
}

func indigoEvent(r memRow) *events.XRPCStreamEvent {
	if r.kind == "identity" {
		return &events.XRPCStreamEvent{RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{Did: r.did, Seq: r.seq, Time: "t"}}
	}
	return &events.XRPCStreamEvent{RepoAccount: &comatproto.SyncSubscribeRepos_Account{Did: r.did, Seq: r.seq, Time: "t", Status: ptr("takendown")}}
}

func (m *indigoMem) Persist(_ context.Context, e *events.XRPCStreamEvent) error {
	did, kind := "", "account"
	if e.RepoIdentity != nil {
		did, kind = e.RepoIdentity.Did, "identity"
	} else {
		did = e.RepoAccount.Did
	}
	m.bcast(indigoEvent(m.add(did, kind)))
	return nil
}

func (m *indigoMem) Playback(_ context.Context, since int64, cb func(*events.XRPCStreamEvent) error) error {
	pass := m.pass()
	if m.onPlayback != nil {
		m.onPlayback(pass, -1)
	}
	for _, r := range m.since(since) {
		if m.onPlayback != nil {
			m.onPlayback(pass, r.seq)
		}
		if err := cb(indigoEvent(r)); err != nil {
			return err
		}
	}
	return nil
}
func (m *indigoMem) TakeDownRepo(context.Context, indigomodels.Uid) error { return nil }
func (m *indigoMem) Flush(context.Context) error                          { return nil }
func (m *indigoMem) Shutdown(context.Context) error                       { return nil }
func (m *indigoMem) SetEventBroadcaster(f func(*events.XRPCStreamEvent))  { m.bcast = f }

// The new side.
type atmosMem struct {
	*memStore
	bcast func(*firehose.Event)
}

func atmosEvent(r memRow) *firehose.Event {
	if r.kind == "identity" {
		return &firehose.Event{RepoIdentity: &acomatproto.SyncSubscribeRepos_Identity{DID: r.did, Seq: r.seq, Time: "t"}}
	}
	return &firehose.Event{RepoAccount: &acomatproto.SyncSubscribeRepos_Account{DID: r.did, Seq: r.seq, Time: "t", Status: gt.Some("takendown")}}
}

func (m *atmosMem) Persist(_ context.Context, e *firehose.Event) error {
	did, kind := "", "account"
	if e.RepoIdentity != nil {
		did, kind = e.RepoIdentity.DID, "identity"
	} else {
		did = e.RepoAccount.DID
	}
	m.bcast(atmosEvent(m.add(did, kind)))
	return nil
}

func (m *atmosMem) Playback(_ context.Context, since int64, cb func(*firehose.Event) error) error {
	pass := m.pass()
	if m.onPlayback != nil {
		m.onPlayback(pass, -1)
	}
	for _, r := range m.since(since) {
		if m.onPlayback != nil {
			m.onPlayback(pass, r.seq)
		}
		if err := cb(atmosEvent(r)); err != nil {
			return err
		}
	}
	return nil
}
func (m *atmosMem) SetEventBroadcaster(f func(*firehose.Event)) { m.bcast = f }

// broadcaster abstracts the two implementations for one scenario. Received
// events are reduced to a comparable string: the frame bytes in indigo's
// encoding (so the comparison also covers the event contents), or a marker for
// channel close.
type broadcaster interface {
	emit(did, kind string)
	subscribe(since *int64) (recv func(timeout time.Duration) (string, bool), cancel func())
	store() *memStore
}

type indigoSide struct {
	em *events.EventManager
	m  *indigoMem
}

func (s *indigoSide) store() *memStore { return s.m.memStore }
func (s *indigoSide) emit(did, kind string) {
	e := indigoEvent(memRow{did: did, kind: kind})
	_ = s.em.AddEvent(context.Background(), e)
}
func (s *indigoSide) subscribe(since *int64) (func(time.Duration) (string, bool), func()) {
	ch, cancel, err := s.em.Subscribe(context.Background(), "diff", nil, since)
	if err != nil {
		panic(err)
	}
	return func(d time.Duration) (string, bool) {
		select {
		case e, ok := <-ch:
			if !ok {
				return "closed", true
			}
			var buf bytes.Buffer
			if err := e.Serialize(&buf); err != nil {
				return "serialize error: " + err.Error(), true
			}
			return fmt.Sprintf("%d:%x", e.Sequence(), buf.Bytes()), true
		case <-time.After(d):
			return "", false
		}
	}, cancel
}

type atmosSide struct {
	em *firehose.EventManager
	m  *atmosMem
}

func (s *atmosSide) store() *memStore { return s.m.memStore }
func (s *atmosSide) emit(did, kind string) {
	_ = s.em.AddEvent(context.Background(), atmosEvent(memRow{did: did, kind: kind}))
}
func (s *atmosSide) subscribe(since *int64) (func(time.Duration) (string, bool), func()) {
	ch, cancel, err := s.em.Subscribe(context.Background(), "diff", nil, since)
	if err != nil {
		panic(err)
	}
	return func(d time.Duration) (string, bool) {
		select {
		case e, ok := <-ch:
			if !ok {
				return "closed", true
			}
			b, err := e.AppendFrame(nil)
			if err != nil {
				return "serialize error: " + err.Error(), true
			}
			return fmt.Sprintf("%d:%x", e.Sequence(), b), true
		case <-time.After(d):
			return "", false
		}
	}, cancel
}

func newSides() []broadcaster {
	im := &indigoMem{memStore: &memStore{}}
	am := &atmosMem{memStore: &memStore{}}
	return []broadcaster{
		&indigoSide{em: events.NewEventManager(im), m: im},
		&atmosSide{em: firehose.NewEventManager(am), m: am},
	}
}

// drain reads until n items arrive or the channel goes quiet.
func drain(recv func(time.Duration) (string, bool), n int, quiet time.Duration) []string {
	var out []string
	for len(out) < n {
		v, ok := recv(quiet)
		if !ok {
			break
		}
		out = append(out, v)
		if v == "closed" {
			break
		}
	}
	return out
}

func seqsOf(items []string) []string {
	out := make([]string, len(items))
	for i, it := range items {
		if j := bytes.IndexByte([]byte(it), ':'); j >= 0 {
			out[i] = it[:j]
		} else {
			out[i] = it
		}
	}
	return out
}

// runScenario runs fn against both broadcasters and requires the same
// observable output from each.
func runScenario(t *testing.T, fn func(t *testing.T, b broadcaster) []string, check func(t *testing.T, got []string)) {
	t.Helper()
	var results [][]string
	for _, b := range newSides() {
		results = append(results, fn(t, b))
	}
	if !slices.Equal(results[0], results[1]) {
		t.Fatalf("broadcasters disagree\n indigo=%v\n new   =%v", seqsOf(results[0]), seqsOf(results[1]))
	}
	check(t, results[1])
}

func wantSeqs(t *testing.T, got []string, want ...string) {
	t.Helper()
	if s := seqsOf(got); !slices.Equal(s, want) {
		t.Fatalf("got %v, want %v", s, want)
	}
}

func TestFirehoseBroadcasterParity(t *testing.T) {
	const quiet = 200 * time.Millisecond

	t.Run("no-cursor", func(t *testing.T) {
		runScenario(t, func(t *testing.T, b broadcaster) []string {
			b.emit("did:plc:a", "account") // before subscribing: not delivered
			recv, cancel := b.subscribe(nil)
			defer cancel()
			b.emit("did:plc:a", "identity")
			b.emit("did:plc:b", "account")
			return drain(recv, 3, quiet)
		}, func(t *testing.T, got []string) { wantSeqs(t, got, "2", "3") })
	})

	t.Run("past-cursor", func(t *testing.T) {
		runScenario(t, func(t *testing.T, b broadcaster) []string {
			for range 5 {
				b.emit("did:plc:a", "identity")
			}
			since := int64(2)
			recv, cancel := b.subscribe(&since)
			defer cancel()
			out := drain(recv, 3, quiet)
			b.emit("did:plc:a", "account")
			return append(out, drain(recv, 1, quiet)...)
		}, func(t *testing.T, got []string) { wantSeqs(t, got, "3", "4", "5", "6") })
	})

	// A deliberate difference. From a cursor above every event, indigo takes
	// the first live event (seq 2) as its marker, expects the second playback
	// to deliver it, and so drops it and resumes at seq 3. Cocoon's manager
	// delivers nothing at or below a cursor, and subscribeRepos moves a cursor
	// like this one to the newest event before it subscribes, so its clients
	// get seq 2 as well.
	t.Run("future-cursor", func(t *testing.T) {
		sides := newSides()
		want := [][]string{{"3"}, {}}
		for i, b := range sides {
			b.emit("did:plc:a", "identity")
			since := int64(100)
			recv, cancel := b.subscribe(&since)
			defer cancel()
			out := drain(recv, 1, quiet)
			b.emit("did:plc:a", "account")
			b.emit("did:plc:a", "account")
			wantSeqs(t, append(out, drain(recv, 2, quiet)...), want[i]...)
		}
	})

	t.Run("cursor-zero-replays-all", func(t *testing.T) {
		runScenario(t, func(t *testing.T, b broadcaster) []string {
			for range 3 {
				b.emit("did:plc:a", "account")
			}
			since := int64(0)
			recv, cancel := b.subscribe(&since)
			defer cancel()
			return drain(recv, 3, quiet)
		}, func(t *testing.T, got []string) { wantSeqs(t, got, "1", "2", "3") })
	})

	// Takedown and deactivation are #account events carrying a status; the
	// broadcaster delivers and replays them like any other, for every DID.
	t.Run("takedown-account-events", func(t *testing.T) {
		runScenario(t, func(t *testing.T, b broadcaster) []string {
			recv, cancel := b.subscribe(nil)
			b.emit("did:plc:taken", "account")
			b.emit("did:plc:taken", "identity")
			out := drain(recv, 2, quiet)
			cancel()
			since := int64(0)
			recv2, cancel2 := b.subscribe(&since)
			defer cancel2()
			return append(out, drain(recv2, 2, quiet)...)
		}, func(t *testing.T, got []string) { wantSeqs(t, got, "1", "2", "1", "2") })
	})

	// Events emitted while playback runs are neither lost nor duplicated
	// across the switch to the live stream. A deliberate difference: indigo's
	// second playback waits for a live event, and cocoon's starts at once. So
	// the last three events are emitted in another order, and look the same.
	t.Run("emit-during-playback", func(t *testing.T) {
		runScenario(t, func(t *testing.T, b broadcaster) []string {
			for range 10 {
				b.emit("did:plc:a", "identity")
			}
			st := b.store()
			fired := map[int]bool{}
			st.onPlayback = func(pass int, seq int64) {
				// During the first playback (subscriber not yet live): these
				// must come from the second playback.
				if pass == 1 && seq == 5 && !fired[1] {
					fired[1] = true
					b.emit("did:plc:a", "account")
					b.emit("did:plc:a", "account")
				}
				// As the second playback starts (subscriber live): these
				// are both buffered live and visible to that playback's
				// query, so the crossover must not send them twice.
				if pass == 2 && seq == -1 && !fired[2] {
					fired[2] = true
					b.emit("did:plc:b", "account")
					b.emit("did:plc:b", "account")
				}
			}
			since := int64(0)
			recv, cancel := b.subscribe(&since)
			defer cancel()
			out := drain(recv, 12, quiet)
			// indigo's second playback runs once the subscriber sees its first
			// live event; send one to start the crossover.
			b.emit("did:plc:b", "account")
			return append(out, drain(recv, 10, quiet)...)
		}, func(t *testing.T, got []string) {
			wantSeqs(t, got, "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15")
		})
	})

	// A subscriber that stops reading is sent ConsumerTooSlow once its 16384
	// buffer fills, then its channel is closed. Two deliberate differences: the
	// frame has the reference PDS's message, where indigo's has none, and comes
	// at once, as there, where indigo sends the buffer first.
	t.Run("slow-consumer", func(t *testing.T) {
		if testing.Short() {
			t.Skip("emits 16k events")
		}
		const buffer = 16 << 10
		for i, message := range []string{"", "Stream consumer too slow"} {
			b := newSides()[i]
			recv, cancel := b.subscribe(nil)
			defer cancel()
			// A few are on their way to the consumer, not in the buffer.
			onTheWay := firehose.DefaultCrossoverBufferSize + 1
			for range buffer + onTheWay + 1 {
				b.emit("did:plc:a", "identity")
			}
			out := drain(recv, buffer+10, 6*time.Second)
			// Keep only the tail: the head are events in order.
			head := max(0, len(out)-2)
			if i == 0 && head != buffer || i == 1 && head > onTheWay {
				t.Fatalf("%d events before the end", head)
			}
			for i, v := range out[:head] {
				if want := fmt.Sprint(i + 1); seqsOf([]string{v})[0] != want {
					t.Fatalf("buffered event %d has seq %s", i, v)
				}
			}
			got := out[head:]
			wantFrame, _ := (&firehose.Event{Error: &firehose.ErrorFrame{Error: "ConsumerTooSlow", Message: message}}).AppendFrame(nil)
			if len(got) != 2 || got[0] != fmt.Sprintf("-1:%x", wantFrame) || got[1] != "closed" {
				t.Fatalf("after the buffer: %v, want ConsumerTooSlow then close", seqsOf(got))
			}
		}
	})
}

// mustMH is the sha2-256 multihash of b.
func mustMH(b []byte) multihash.Multihash {
	h, err := multihash.Sum(b, multihash.SHA2_256, -1)
	if err != nil {
		panic(err)
	}
	return h
}
