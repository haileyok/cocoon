package server

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/api/atproto"
	atp "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/bluesky-social/indigo/events"
	"github.com/bluesky-social/indigo/events/schedulers/sequential"
	lexutil "github.com/bluesky-social/indigo/lex/util"
	"github.com/gorilla/websocket"
	"github.com/ipfs/go-cid"
	"github.com/jcalabro/atmos"
	acrypto "github.com/jcalabro/atmos/crypto"
	aidentity "github.com/jcalabro/atmos/identity"
	"github.com/jcalabro/atmos/streaming"
	async "github.com/jcalabro/atmos/sync"
	"github.com/jcalabro/gt"
	"github.com/multiformats/go-multihash"

	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/models"
)

// firehoseWrites drives a create/create/create/update/delete sequence, one
// commit each, and returns the number of #commit events it produced.
func firehoseWrites(t *testing.T, s *Server, did string) int {
	t.Helper()
	rk := []string{"3l3qo2vutsw2a", "3l3qo2vutsw2b", "3l3qo2vutsw2c"}
	for i := range rk {
		mustApply(t, s, did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: &rk[i], Record: rmPostRecord(fmt.Sprintf("post %d", i))})
	}
	mustApply(t, s, did, Op{Type: OpTypeUpdate, Collection: "app.bsky.feed.post", Rkey: &rk[0], Record: rmPostRecord("edited")})
	mustApply(t, s, did, Op{Type: OpTypeDelete, Collection: "app.bsky.feed.post", Rkey: &rk[1]})
	return 5
}

// Both an atmos streaming client and indigo's consumer read the new stream
// from the real websocket handler, replaying from the start, and verify every
// commit: indigo with VerifyCommitMessage, atmos with InvertCommit (the
// inverted tree must be the advertised prevData).
func TestFirehoseConsumersVerifyNewStream(t *testing.T) {
	s := newSubscribeTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	want := firehoseWrites(t, s, acct.Did)
	url := startSubscribeReposServer(t, s)
	oldest, _, ok, err := s.evtpersister.EventSeqRange(context.Background())
	if err != nil || !ok {
		t.Fatalf("event range: ok=%v err=%v", ok, err)
	}
	cursor := oldest - 1

	t.Run("atmos", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		// A full Sync 1.1 verifier (signature, rev chain, inversion), with
		// the account's key served by an offline resolver.
		key, err := acrypto.ParsePrivateK256(acct.SigningKey)
		if err != nil {
			t.Fatal(err)
		}
		dir := &aidentity.Directory{Resolver: staticResolver{did: acct.Did, key: key.PublicKey().Multibase()}, SkipHandleVerification: true}
		verifier, err := async.NewVerifier(async.VerifierOptions{
			Directory:  dir,
			StateStore: async.NewMemStateStore(),
			Policy:     gt.Some(async.PolicyError),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer verifier.Close()
		client, err := streaming.NewClient(streaming.Options{URL: url, Cursor: gt.Some(cursor), Verifier: gt.Some(verifier), Parallelism: gt.Some(1)})
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		got, ops := 0, 0
	read:
		for batch, err := range client.Events(ctx) {
			if err != nil {
				t.Fatalf("atmos stream: %v", err)
			}
			for _, evt := range batch {
				if evt.Commit == nil {
					continue
				}
				inv, err := async.InvertCommit(evt.Commit)
				if err != nil {
					t.Fatalf("atmos InvertCommit rev %s: %v", evt.Commit.Rev, err)
				}
				if !evt.Commit.PrevData.HasVal() || inv.String() != evt.Commit.PrevData.Val().Link {
					t.Fatalf("atmos inverted tree %s, prevData %v", inv, evt.Commit.PrevData)
				}
				for _, err := range evt.Operations() {
					if err != nil {
						t.Fatalf("atmos operations: %v", err)
					}
					ops++
				}
				if got++; got == want {
					break read
				}
			}
		}
		if got != want || ops != want {
			t.Fatalf("atmos verified %d commits / %d ops, want %d", got, ops, want)
		}
	})

	t.Run("indigo", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		conn, _, err := websocket.DefaultDialer.Dial(fmt.Sprintf("%s?cursor=%d", url, cursor), http.Header{"User-Agent": []string{"indigo-consumer"}})
		if err != nil {
			t.Fatal(err)
		}
		var (
			mu   sync.Mutex
			got  int
			errs []error
		)
		rsc := &events.RepoStreamCallbacks{
			RepoCommit: func(evt *atproto.SyncSubscribeRepos_Commit) error {
				_, verr := atp.VerifyCommitMessage(ctx, evt)
				mu.Lock()
				defer mu.Unlock()
				if verr != nil {
					errs = append(errs, fmt.Errorf("rev %s: %w", evt.Rev, verr))
				}
				if got++; got == want {
					cancel()
				}
				return nil
			},
		}
		go func() {
			<-ctx.Done()
			_ = conn.Close()
		}()
		_ = events.HandleRepoStream(ctx, conn, sequential.NewScheduler("compat", rsc.EventHandler), slog.Default())
		mu.Lock()
		defer mu.Unlock()
		if len(errs) > 0 {
			t.Fatalf("indigo VerifyCommitMessage: %v", errs)
		}
		if got != want {
			t.Fatalf("indigo consumer saw %d commits, want %d", got, want)
		}
	})
}

// Rows the new code writes decode with the old code (downgrade), and rows the
// old code wrote replay through the new persister as the frames indigo sent.
func TestFirehoseStoredRowsCompat(t *testing.T) {
	s := newSubscribeTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	firehoseWrites(t, s, acct.Did)
	ctx := context.Background()

	var rows []models.EventRecord
	if err := s.db.Client().Order("seq").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	commits := 0
	for _, row := range rows {
		old, err := oldDeserializeEvent(row.Type, row.Data)
		if err != nil {
			t.Fatalf("old code cannot read %s row %d: %v", row.Type, row.Seq, err)
		}
		if again := oldSerializeEvent(t, old); !bytes.Equal(again, row.Data) {
			t.Fatalf("%s row %d is not what the old code would write\n row=%x\n old=%x", row.Type, row.Seq, row.Data, again)
		}
		if old.RepoCommit != nil {
			commits++
			if _, err := atp.VerifyCommitMessage(ctx, old.RepoCommit); err != nil {
				t.Fatalf("old code reads an unverifiable commit at %d: %v", row.Seq, err)
			}
		}
	}
	if commits != 5 {
		t.Fatalf("found %d commit rows, want 5", commits)
	}

	// Rows the old code wrote replay as indigo's frames. Re-encode each event
	// with the old (cbor-gen) encoder and store those bytes in a fresh
	// event table, so the replay below decodes old-encoder output.
	s2 := newSubscribeTestServer(t)
	byFrame := map[int64][]byte{}
	for _, row := range rows {
		old, err := oldDeserializeEvent(row.Type, row.Data)
		if err != nil {
			t.Fatal(err)
		}
		insertOldRow(t, s2, row.Type, row.Did, old)
		var buf bytes.Buffer
		if err := old.Serialize(&buf); err != nil {
			t.Fatal(err)
		}
		byFrame[old.Sequence()] = buf.Bytes()
	}
	n := 0
	if err := s2.evtpersister.Playback(ctx, 0, func(e *firehose.Event) error {
		frame, err := e.AppendFrame(nil)
		if err != nil {
			return err
		}
		if !bytes.Equal(frame, byFrame[e.Sequence()]) {
			return fmt.Errorf("seq %d replays a different frame\n indigo=%x\n new   =%x", e.Sequence(), byFrame[e.Sequence()], frame)
		}
		n++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n != len(rows) {
		t.Fatalf("replayed %d of %d rows", n, len(rows))
	}
}

// insertOldRow stores evt in event_records exactly as the pre-Step-6
// persister did: the cbor-gen body, at the event's own seq. It advances the
// persister's seq past it so later events follow.
func insertOldRow(t *testing.T, s *Server, typ, did string, evt *events.XRPCStreamEvent) {
	t.Helper()
	p := s.evtpersister
	p.Lk.Lock()
	defer p.Lk.Unlock()
	rec := &models.EventRecord{Seq: evt.Sequence(), CreatedAt: time.Now(), Did: did, Type: typ, Data: oldSerializeEvent(t, evt)}
	if err := s.db.Client().Create(rec).Error; err != nil {
		t.Fatal(err)
	}
	if rec.Seq > p.Seq {
		p.Seq = rec.Seq
	}
}

// A #commit row the old code stored with blob links atmos cannot represent
// (a legacy CIDv0 ref and a CIDv1 dag-pb ref) replays without them, and the
// subscriber keeps receiving everything after it: replay is not aborted and
// the connection is not dropped. Indigo replayed these rows; the only
// difference is the missing deprecated blobs entries.
func TestFirehoseReplaysLegacyBlobLinks(t *testing.T) {
	s := newSubscribeTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	firehoseWrites(t, s, acct.Did) // a real commit to borrow
	var rows []models.EventRecord
	if err := s.db.Client().Where("type = ?", "commit").Order("seq desc").Limit(1).Find(&rows).Error; err != nil || len(rows) != 1 {
		t.Fatalf("find commit row: %v", err)
	}
	legacy, err := oldDeserializeEvent("commit", rows[0].Data)
	if err != nil {
		t.Fatal(err)
	}

	h, err := multihash.Sum([]byte("legacy blob"), multihash.SHA2_256, -1)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := cid.NewPrefixV1(cid.Raw, multihash.SHA2_256).Sum([]byte("kept blob"))
	if err != nil {
		t.Fatal(err)
	}
	legacy.RepoCommit.Blobs = []lexutil.LexLink{
		lexutil.LexLink(cid.NewCidV0(h)), lexutil.LexLink(raw), lexutil.LexLink(cid.NewCidV1(cid.DagProtobuf, h)),
	}

	_, before := seedEvents(t, s, 2)
	legacy.RepoCommit.Seq = before + 1
	insertOldRow(t, s, "commit", acct.Did, legacy)
	_, after := seedEvents(t, s, 2)
	if after != before+3 {
		t.Fatalf("seq after legacy row = %d, want %d", after, before+3)
	}

	cursor := before - 2 // replay the two events before the legacy row too
	conn := dialSubscribeRepos(t, startSubscribeReposServer(t, s), &cursor)
	defer conn.Close()
	for seq := before - 1; seq <= after; seq++ {
		f := readWSFrame(t, conn)
		if f.header.Op != events.EvtKindMessage {
			t.Fatalf("seq %d: got op %d (error frame), want a message", seq, f.header.Op)
		}
		if seq != before+1 {
			if f.header.MsgType != "#account" {
				t.Fatalf("seq %d: got %q, want #account", seq, f.header.MsgType)
			}
			continue
		}
		if f.header.MsgType != "#commit" {
			t.Fatalf("legacy row: got %q, want #commit", f.header.MsgType)
		}
		var got atproto.SyncSubscribeRepos_Commit
		if err := got.UnmarshalCBOR(bytes.NewReader(f.body)); err != nil {
			t.Fatal(err)
		}
		if got.Seq != before+1 || len(got.Blobs) != 1 || cid.Cid(got.Blobs[0]) != raw {
			t.Fatalf("legacy commit replayed seq=%d blobs=%v, want seq %d with only %s", got.Seq, got.Blobs, before+1, raw)
		}
		want := *legacy.RepoCommit
		want.Blobs = []lexutil.LexLink{lexutil.LexLink(raw)}
		var wb, gb bytes.Buffer
		if err := want.MarshalCBOR(&wb); err != nil {
			t.Fatal(err)
		}
		if err := got.MarshalCBOR(&gb); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(wb.Bytes(), gb.Bytes()) {
			t.Fatal("legacy commit changed beyond its unrepresentable blobs")
		}
		if _, err := atp.VerifyCommitMessage(context.Background(), &got); err != nil {
			t.Fatalf("legacy commit no longer verifies: %v", err)
		}
	}
	// Still connected and live.
	emitAccountEvent(s)
	if f := readWSFrame(t, conn); f.header.MsgType != "#account" {
		t.Fatalf("after replay: got %q, want a live #account", f.header.MsgType)
	}
}

// oldDeserializeEvent and oldSerializeEvent are the pre-Step-6 persister's
// codecs, kept here as the downgrade oracle.
func oldDeserializeEvent(typ string, data []byte) (*events.XRPCStreamEvent, error) {
	r := bytes.NewReader(data)
	switch typ {
	case "commit":
		var e atproto.SyncSubscribeRepos_Commit
		return &events.XRPCStreamEvent{RepoCommit: &e}, e.UnmarshalCBOR(r)
	case "sync":
		var e atproto.SyncSubscribeRepos_Sync
		return &events.XRPCStreamEvent{RepoSync: &e}, e.UnmarshalCBOR(r)
	case "identity":
		var e atproto.SyncSubscribeRepos_Identity
		return &events.XRPCStreamEvent{RepoIdentity: &e}, e.UnmarshalCBOR(r)
	case "account":
		var e atproto.SyncSubscribeRepos_Account
		return &events.XRPCStreamEvent{RepoAccount: &e}, e.UnmarshalCBOR(r)
	}
	return nil, fmt.Errorf("unknown event type: %s", typ)
}

func oldSerializeEvent(t *testing.T, e *events.XRPCStreamEvent) []byte {
	t.Helper()
	var buf bytes.Buffer
	var err error
	switch {
	case e.RepoCommit != nil:
		err = e.RepoCommit.MarshalCBOR(&buf)
	case e.RepoSync != nil:
		err = e.RepoSync.MarshalCBOR(&buf)
	case e.RepoIdentity != nil:
		err = e.RepoIdentity.MarshalCBOR(&buf)
	case e.RepoAccount != nil:
		err = e.RepoAccount.MarshalCBOR(&buf)
	}
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// staticResolver serves one DID document with an #atproto Multikey.
type staticResolver struct {
	did, key string
}

func (r staticResolver) ResolveDID(_ context.Context, did atmos.DID) (*aidentity.DIDDocument, error) {
	if string(did) != r.did {
		return nil, fmt.Errorf("unknown did %s", did)
	}
	return &aidentity.DIDDocument{
		ID: r.did,
		VerificationMethod: []aidentity.VerificationMethod{{
			ID: r.did + "#atproto", Type: "Multikey", Controller: r.did, PublicKeyMultibase: r.key,
		}},
	}, nil
}

func (r staticResolver) ResolveHandle(context.Context, atmos.Handle) (atmos.DID, error) {
	return "", fmt.Errorf("no handles")
}
