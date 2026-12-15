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
	"github.com/gorilla/websocket"
	"github.com/jcalabro/atmos"
	acrypto "github.com/jcalabro/atmos/crypto"
	aidentity "github.com/jcalabro/atmos/identity"
	"github.com/jcalabro/atmos/streaming"
	async "github.com/jcalabro/atmos/sync"
	"github.com/jcalabro/gt"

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

	// Rows as the old code stored them replay as indigo's frames.
	legacy := make([]*events.XRPCStreamEvent, 0, len(rows))
	for _, row := range rows {
		old, _ := oldDeserializeEvent(row.Type, row.Data)
		legacy = append(legacy, old)
	}
	byFrame := map[int64][]byte{}
	for _, e := range legacy {
		var buf bytes.Buffer
		if err := e.Serialize(&buf); err != nil {
			t.Fatal(err)
		}
		byFrame[e.Sequence()] = buf.Bytes()
	}
	n := 0
	if err := s.evtpersister.Playback(ctx, 0, func(e *firehose.Event) error {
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
