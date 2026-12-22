package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/api/atproto"
	atp "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/atmos/cbor"
	acrypto "github.com/jcalabro/atmos/crypto"
	aidentity "github.com/jcalabro/atmos/identity"
	async "github.com/jcalabro/atmos/sync"
	"github.com/jcalabro/gt"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/lexdata"
)

// verifyCommitEvent checks a #commit the way relays and appviews do: atmos's
// Sync 1.1 verifier (duplicate paths, signature, inversion to prevData, op
// CIDs) and indigo's VerifyCommitMessage. It returns the CAR's blocks.
func verifyCommitEvent(t *testing.T, acct *testAccount, evt *comatproto.SyncSubscribeRepos_Commit) map[cbor.CID]bool {
	t.Helper()
	key, err := acrypto.ParsePrivateK256(acct.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := &aidentity.Directory{Resolver: staticResolver{did: acct.Did, key: key.PublicKey().Multibase()}, SkipHandleVerification: true}
	verifier, err := async.NewVerifier(async.VerifierOptions{Directory: dir, StateStore: async.NewMemStateStore(), Policy: gt.Some(async.PolicyError)})
	if err != nil {
		t.Fatal(err)
	}
	defer verifier.Close()
	if _, err := verifier.VerifyCommit(context.Background(), evt); err != nil {
		t.Fatalf("atmos VerifyCommit: %v", err)
	}
	inv, err := async.InvertCommit(evt)
	if err != nil {
		t.Fatalf("atmos InvertCommit: %v", err)
	}
	if !evt.PrevData.HasVal() || inv.String() != evt.PrevData.Val().Link {
		t.Fatalf("inverted tree %s, prevData %v", inv, evt.PrevData)
	}
	raw, err := evt.MarshalCBOR()
	if err != nil {
		t.Fatal(err)
	}
	var old atproto.SyncSubscribeRepos_Commit
	if err := old.UnmarshalCBOR(bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	if _, err := atp.VerifyCommitMessage(context.Background(), &old); err != nil {
		t.Fatalf("indigo VerifyCommitMessage: %v", err)
	}
	r, err := carutil.NewReader(bytes.NewReader(evt.Blocks))
	if err != nil {
		t.Fatal(err)
	}
	blocks := map[cbor.CID]bool{}
	for {
		b, err := r.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		blocks[b.CID] = true
	}
	return blocks
}

func nextCommit(t *testing.T, evts <-chan *firehose.Event) *comatproto.SyncSubscribeRepos_Commit {
	t.Helper()
	select {
	case evt := <-evts:
		if evt.RepoCommit == nil {
			t.Fatalf("expected a #commit event, got %+v", evt)
		}
		return evt.RepoCommit
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for #commit event")
		return nil
	}
}

type wantOp struct{ action, prev, cid string }

// recordCID is the CID applyWrites stores for rec.
func recordCID(t *testing.T, rec *MarshalableMap) string {
	t.Helper()
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	out, err := lexdata.ParseJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	d, err := lexdata.EncodeCBOR(out)
	if err != nil {
		t.Fatal(err)
	}
	return cbor.ComputeCID(cbor.CodecDagCBOR, d).String()
}

// A batch that writes one path more than once commits one op for that
// path, from its value before the batch to its value after, as both
// atmos's and indigo's verifiers refuse a #commit listing a path twice.
// The record versions the batch superseded are not in the event.
func TestApplyWritesSamePathTwiceNetOp(t *testing.T) {
	const coll = "app.bsky.feed.post"
	orig, v1, v2 := rmPostRecord("original"), rmPostRecord("first"), rmPostRecord("second")
	cases := []struct {
		name string
		ops  func(existing, fresh *string) []Op
		want []wantOp
		gone []*MarshalableMap // record blocks the CAR must not carry
	}{
		{
			name: "create-then-update",
			ops: func(_, fresh *string) []Op {
				return []Op{
					{Type: OpTypeCreate, Collection: coll, Rkey: fresh, Record: v1},
					{Type: OpTypeUpdate, Collection: coll, Rkey: fresh, Record: v2},
				}
			},
			want: []wantOp{{"create", "", recordCID(t, v2)}},
			gone: []*MarshalableMap{v1},
		},
		{
			name: "update-twice",
			ops: func(existing, _ *string) []Op {
				return []Op{
					{Type: OpTypeUpdate, Collection: coll, Rkey: existing, Record: v1},
					{Type: OpTypeUpdate, Collection: coll, Rkey: existing, Record: v2},
				}
			},
			want: []wantOp{{"update", recordCID(t, orig), recordCID(t, v2)}},
			gone: []*MarshalableMap{v1},
		},
		{
			name: "update-then-delete",
			ops: func(existing, _ *string) []Op {
				return []Op{
					{Type: OpTypeUpdate, Collection: coll, Rkey: existing, Record: v1},
					{Type: OpTypeDelete, Collection: coll, Rkey: existing},
				}
			},
			want: []wantOp{{"delete", recordCID(t, orig), ""}},
			gone: []*MarshalableMap{v1},
		},
		{
			name: "delete-then-recreate",
			ops: func(existing, _ *string) []Op {
				return []Op{
					{Type: OpTypeDelete, Collection: coll, Rkey: existing},
					{Type: OpTypeCreate, Collection: coll, Rkey: existing, Record: v1},
				}
			},
			want: []wantOp{{"update", recordCID(t, orig), recordCID(t, v1)}},
		},
		{
			name: "update-then-revert",
			ops: func(existing, _ *string) []Op {
				return []Op{
					{Type: OpTypeUpdate, Collection: coll, Rkey: existing, Record: v1},
					{Type: OpTypeUpdate, Collection: coll, Rkey: existing, Record: orig},
				}
			},
			want: nil,
			gone: []*MarshalableMap{v1},
		},
		{
			name: "create-then-delete",
			ops: func(_, fresh *string) []Op {
				return []Op{
					{Type: OpTypeCreate, Collection: coll, Rkey: fresh, Record: v1},
					{Type: OpTypeDelete, Collection: coll, Rkey: fresh},
				}
			},
			want: nil,
			gone: []*MarshalableMap{v1},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newSubscribeTestServer(t)
			acct := s.createTestAccount(t, "alice.pds.test")
			s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
			existing, fresh := strPtr("existing"), strPtr("fresh")
			mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: coll, Rkey: existing, Record: orig})

			evts, cancel, err := s.evtman.Subscribe(context.Background(), "test", nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer cancel()
			mustApply(t, s, acct.Did, tc.ops(existing, fresh)...)
			evt := nextCommit(t, evts)
			blocks := verifyCommitEvent(t, acct, evt)

			var got []wantOp
			for _, op := range evt.Ops {
				w := wantOp{action: op.Action}
				if op.Prev.HasVal() {
					w.prev = op.Prev.Val().Link
				}
				if op.CID.HasVal() {
					w.cid = op.CID.Val().Link
				}
				got = append(got, w)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("ops = %+v, want %+v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("ops = %+v, want %+v", got, tc.want)
				}
			}
			for _, rec := range tc.gone {
				c, err := cbor.ParseCIDString(recordCID(t, rec))
				if err != nil {
					t.Fatal(err)
				}
				if blocks[c] {
					t.Fatalf("event carries the superseded record block %s", c)
				}
			}
			// The repo still takes the next write, whether that reads a part of the
			// tree or all of it.
			mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: coll, Rkey: strPtr("after1"), Record: rmPostRecord("after1")})
			uncheck(t, s, acct.Did)
			mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: coll, Rkey: strPtr("after2"), Record: rmPostRecord("after2")})
		})
	}
}

// putRecord with the record's current content and deleteRecord of a record
// that does not exist change nothing. The reference PDS makes no commit for
// either: no new rev, no #commit event, and a response without `commit`.
func TestSingleRecordNoopWritesDoNotCommit(t *testing.T) {
	for _, endpoint := range []string{"putRecord", "deleteRecord"} {
		t.Run(endpoint, func(t *testing.T) {
			s, account := endpointTestServer(t)
			s.repoman = NewRepoMan(s)
			manager, persister := s.newTestEvtmanPersister(t)
			s.evtman = manager
			s.seedGenesisRepo(t, account.Did, account.SigningKey)
			rec := rmPostRecord("same")
			mustApply(t, s, account.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("existing"), Record: rec})
			session, err := s.createSession(context.Background(), &mustRepoActor(t, s, account.Did).Repo)
			if err != nil {
				t.Fatal(err)
			}
			before := mustRepoActor(t, s, account.Did).Repo
			_, seqBefore, _, err := persister.EventSeqRange(context.Background())
			if err != nil {
				t.Fatal(err)
			}

			body := map[string]any{"collection": "app.bsky.feed.post", "rkey": "existing", "record": *rec}
			if endpoint == "deleteRecord" {
				body = map[string]any{"collection": "app.bsky.feed.post", "rkey": "absent"}
			}
			w := httptest.NewRecorder()
			s.echo.ServeHTTP(w, repoSwapRequest(t, account.Did, session.AccessToken, endpoint, body))
			if w.Code != http.StatusOK {
				t.Fatalf("%s: %d %s", endpoint, w.Code, w.Body.String())
			}
			var out map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
			if _, ok := out["commit"]; ok {
				t.Fatalf("no-op %s returned a commit: %s", endpoint, w.Body.String())
			}
			if endpoint == "putRecord" && out["cid"] != recordCID(t, rec) {
				t.Fatalf("putRecord cid = %v, want %s", out["cid"], recordCID(t, rec))
			}
			after := mustRepoActor(t, s, account.Did).Repo
			if !bytes.Equal(before.Root, after.Root) || before.Rev != after.Rev {
				t.Fatalf("no-op %s moved the head: rev %s -> %s", endpoint, before.Rev, after.Rev)
			}
			_, seqAfter, _, err := persister.EventSeqRange(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if seqAfter != seqBefore {
				t.Fatalf("no-op %s published an event (seq %d -> %d)", endpoint, seqBefore, seqAfter)
			}

			// The next real write still commits on the unchanged head.
			mustApply(t, s, account.Did, Op{Type: OpTypeUpdate, Collection: "app.bsky.feed.post", Rkey: strPtr("existing"), Record: rmPostRecord("changed")})
		})
	}
}

// applyWrites commits even when nothing changes, as the reference PDS
// does: a new rev and a #commit. The reference lists an update to
// identical content as an update whose cid is its prev, which indigo's
// VerifyCommitMessage rejects ("invalid operation"); cocoon lists no op.
func TestApplyWritesUnchangedUpdateStillCommits(t *testing.T) {
	s := newSubscribeTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	rec := rmPostRecord("same")
	mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("existing"), Record: rec})
	before := mustRepoActor(t, s, acct.Did).Repo

	evts, cancel, err := s.evtman.Subscribe(context.Background(), "test", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	results, err := s.repoman.applyWrites(context.Background(), before, []Op{
		{Type: OpTypeUpdate, Collection: "app.bsky.feed.post", Rkey: strPtr("existing"), Record: rec},
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if results[0].Commit == nil || results[0].Commit.Rev <= before.Rev {
		t.Fatalf("applyWrites did not commit a new rev: %+v", results[0].Commit)
	}
	evt := nextCommit(t, evts)
	if evt.Rev != results[0].Commit.Rev || len(evt.Ops) != 0 {
		t.Fatalf("event rev %s ops %+v, want rev %s and no ops", evt.Rev, evt.Ops, results[0].Commit.Rev)
	}
	verifyCommitEvent(t, acct, evt)
}

// Only putRecord upserts. A create on a key that holds a record, and an
// update of a key that holds none, are refused, as the reference PDS
// refuses them (its MST add and update throw), with nothing written. The
// reference answers 500; cocoon answers 400 InvalidRequest. Earlier writes
// in the batch count: a create after a delete of the key, and an update
// after a create of it, are allowed.
func TestCreateExistingAndUpdateMissingRefused(t *testing.T) {
	coll := "app.bsky.feed.post"
	cases := []struct {
		name, endpoint string
		body           map[string]any
		wantErr        bool
		want           []string // applyWrites result types
	}{
		{name: "createRecord-existing", endpoint: "createRecord", wantErr: true,
			body: map[string]any{"collection": coll, "rkey": "existing", "record": postRecord("new")}},
		{name: "applyWrites-create-existing", endpoint: "applyWrites", wantErr: true,
			body: map[string]any{"writes": []any{map[string]any{"$type": OpTypeCreate, "collection": coll, "rkey": "existing", "value": postRecord("new")}}}},
		{name: "applyWrites-update-missing", endpoint: "applyWrites", wantErr: true,
			body: map[string]any{"writes": []any{map[string]any{"$type": OpTypeUpdate, "collection": coll, "rkey": "absent", "value": postRecord("new")}}}},
		{name: "applyWrites-create-twice", endpoint: "applyWrites", wantErr: true,
			body: map[string]any{"writes": []any{
				map[string]any{"$type": OpTypeCreate, "collection": coll, "rkey": "fresh", "value": postRecord("a")},
				map[string]any{"$type": OpTypeCreate, "collection": coll, "rkey": "fresh", "value": postRecord("b")},
			}}},
		{name: "applyWrites-later-write-refused", endpoint: "applyWrites", wantErr: true,
			body: map[string]any{"writes": []any{
				map[string]any{"$type": OpTypeCreate, "collection": coll, "rkey": "fresh", "value": postRecord("a")},
				map[string]any{"$type": OpTypeUpdate, "collection": coll, "rkey": "absent", "value": postRecord("b")},
			}}},
		{name: "applyWrites-delete-then-create", endpoint: "applyWrites",
			want: []string{"com.atproto.repo.applyWrites#deleteResult", "com.atproto.repo.applyWrites#createResult"},
			body: map[string]any{"writes": []any{
				map[string]any{"$type": OpTypeDelete, "collection": coll, "rkey": "existing"},
				map[string]any{"$type": OpTypeCreate, "collection": coll, "rkey": "existing", "value": postRecord("new")},
			}}},
		{name: "applyWrites-create-then-update", endpoint: "applyWrites",
			want: []string{"com.atproto.repo.applyWrites#createResult", "com.atproto.repo.applyWrites#updateResult"},
			body: map[string]any{"writes": []any{
				map[string]any{"$type": OpTypeCreate, "collection": coll, "rkey": "fresh", "value": postRecord("a")},
				map[string]any{"$type": OpTypeUpdate, "collection": coll, "rkey": "fresh", "value": postRecord("b")},
			}}},
		{name: "putRecord-existing", endpoint: "putRecord",
			body: map[string]any{"collection": coll, "rkey": "existing", "record": postRecord("new")}},
		{name: "putRecord-missing", endpoint: "putRecord",
			body: map[string]any{"collection": coll, "rkey": "absent", "record": postRecord("new")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, account := endpointTestServer(t)
			s.repoman = NewRepoMan(s)
			manager, persister := s.newTestEvtmanPersister(t)
			s.evtman = manager
			s.seedGenesisRepo(t, account.Did, account.SigningKey)
			original := rmPostRecord("original")
			mustApply(t, s, account.Did, Op{Type: OpTypeCreate, Collection: coll, Rkey: strPtr("existing"), Record: original})
			session, err := s.createSession(context.Background(), &mustRepoActor(t, s, account.Did).Repo)
			if err != nil {
				t.Fatal(err)
			}
			before := mustRepoActor(t, s, account.Did).Repo
			_, seqBefore, _, err := persister.EventSeqRange(context.Background())
			if err != nil {
				t.Fatal(err)
			}

			w := httptest.NewRecorder()
			s.echo.ServeHTTP(w, repoSwapRequest(t, account.Did, session.AccessToken, tc.endpoint, tc.body))
			after := mustRepoActor(t, s, account.Did).Repo
			_, seqAfter, _, err := persister.EventSeqRange(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantErr {
				var got struct{ Error, Message string }
				if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
					t.Fatal(err)
				}
				if w.Code != http.StatusBadRequest || got.Error != "InvalidRequest" || got.Message == "" {
					t.Fatalf("got %d %s, want 400 InvalidRequest with a message", w.Code, w.Body.String())
				}
				if !bytes.Equal(before.Root, after.Root) || before.Rev != after.Rev || seqAfter != seqBefore {
					t.Fatal("refused write changed the repository or published an event")
				}
				if got := walkMstLeaves(t, s, account.Did)[coll+"/existing"].String(); got != recordCID(t, original) {
					t.Fatalf("existing record is %s, want the original %s", got, recordCID(t, original))
				}
				return
			}
			if w.Code != http.StatusOK || after.Rev == before.Rev {
				t.Fatalf("got %d %s, want a committed write", w.Code, w.Body.String())
			}
			if tc.want != nil {
				var out ComAtprotoRepoApplyWritesOutput
				if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
					t.Fatal(err)
				}
				var types []string
				for _, r := range out.Results {
					types = append(types, derefString(r.Type))
				}
				if len(types) != len(tc.want) || strings.Join(types, ",") != strings.Join(tc.want, ",") {
					t.Fatalf("result types %v, want %v", types, tc.want)
				}
			}
		})
	}
}

// applyCapture runs one applyWrites batch on did and returns its #commit,
// checked by verifyCommitEvent, and the CAR's blocks.
func applyCapture(t *testing.T, s *Server, acct *testAccount, ops ...Op) (*comatproto.SyncSubscribeRepos_Commit, map[cbor.CID]bool) {
	t.Helper()
	evts, cancel, err := s.evtman.Subscribe(context.Background(), "test", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	if _, err := s.repoman.applyWrites(context.Background(), mustRepoActor(t, s, acct.Did).Repo, ops, nil, nil); err != nil {
		t.Fatalf("applyWrites: %v", err)
	}
	evt := nextCommit(t, evts)
	return evt, verifyCommitEvent(t, acct, evt)
}

func mustCID(t *testing.T, s string) cbor.CID {
	t.Helper()
	c, err := cbor.ParseCIDString(s)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// An empty batch, or one whose writes cancel out (create then delete one
// key), commits a new rev that lists no ops, and its CAR still carries the
// tree's root, so both verifiers accept it.
func TestApplyWritesZeroOpCommitVerifies(t *testing.T) {
	for _, name := range []string{"empty-tree", "with-record"} {
		t.Run(name, func(t *testing.T) {
			s := newSubscribeTestServer(t)
			acct := s.createTestAccount(t, "alice.pds.test")
			s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
			if name == "with-record" {
				mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("existing"), Record: rmPostRecord("x")})
			}
			before := mustRepoActor(t, s, acct.Did).Repo
			for _, ops := range [][]Op{nil, {
				{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr("transient"), Record: rmPostRecord("gone")},
				{Type: OpTypeDelete, Collection: "app.bsky.feed.post", Rkey: strPtr("transient")},
			}} {
				evt, blocks := applyCapture(t, s, acct, ops...)
				if len(evt.Ops) != 0 || evt.Rev <= before.Rev {
					t.Fatalf("%d writes: rev %s ops %+v, want a new rev and no ops", len(ops), evt.Rev, evt.Ops)
				}
				if !blocks[mustCID(t, evt.PrevData.Val().Link)] {
					t.Fatalf("%d writes: CAR lacks the (unchanged) tree root", len(ops))
				}
				before = mustRepoActor(t, s, acct.Did).Repo
			}
		})
	}
}

// Deleting a record and recreating it with the same content in one batch
// changes nothing: no op is listed, the record and its block survive, and
// the stored repo still opens.
func TestApplyWritesDeleteThenRecreateIdentical(t *testing.T) {
	s := newSubscribeTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	rec := rmPostRecord("same")
	key := strPtr("existing")
	mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: key, Record: rec})
	evt, _ := applyCapture(t, s, acct,
		Op{Type: OpTypeDelete, Collection: "app.bsky.feed.post", Rkey: key},
		Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: key, Record: rec},
	)
	if len(evt.Ops) != 0 {
		t.Fatalf("ops %+v, want none", evt.Ops)
	}
	if got := walkMstLeaves(t, s, acct.Did)["app.bsky.feed.post/existing"].String(); got != recordCID(t, rec) {
		t.Fatalf("record is %s, want %s", got, recordCID(t, rec))
	}
	if _, err := s.getBlockstore(context.Background(), acct.Did).GetBlock(mustCID(t, recordCID(t, rec))); err != nil {
		t.Fatalf("record block was deleted: %v", err)
	}
	s.repoman = NewRepoMan(s)
	mustApply(t, s, acct.Did, Op{Type: OpTypeUpdate, Collection: "app.bsky.feed.post", Rkey: key, Record: rmPostRecord("changed")})
}

// A CID the batch supersedes at one path but leaves as the final value at
// another must stay in the CAR (the create's record) and in storage.
func TestApplyWritesSupersededCIDLiveElsewhere(t *testing.T) {
	const coll = "app.bsky.feed.post"
	orig, v1, v2 := rmPostRecord("original"), rmPostRecord("first"), rmPostRecord("second")
	cases := []struct {
		name string
		ops  []Op
		live *MarshalableMap // record superseded at "a", final at "b"
	}{
		{"pre-batch-value", []Op{
			{Type: OpTypeUpdate, Collection: coll, Rkey: strPtr("a"), Record: v1},
			{Type: OpTypeCreate, Collection: coll, Rkey: strPtr("b"), Record: orig},
		}, orig},
		{"written-in-batch", []Op{
			{Type: OpTypeUpdate, Collection: coll, Rkey: strPtr("a"), Record: v1},
			{Type: OpTypeUpdate, Collection: coll, Rkey: strPtr("a"), Record: v2},
			{Type: OpTypeCreate, Collection: coll, Rkey: strPtr("b"), Record: v1},
		}, v1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newSubscribeTestServer(t)
			acct := s.createTestAccount(t, "alice.pds.test")
			s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
			mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: coll, Rkey: strPtr("a"), Record: orig})
			evt, blocks := applyCapture(t, s, acct, tc.ops...)
			live := mustCID(t, recordCID(t, tc.live))
			if !blocks[live] {
				t.Fatalf("CAR lacks %s, the final value at b (ops %+v)", live, evt.Ops)
			}
			if _, err := s.getBlockstore(context.Background(), acct.Did).GetBlock(live); err != nil {
				t.Fatalf("record block live at b was deleted: %v", err)
			}
			s.repoman = NewRepoMan(s)
			mustApply(t, s, acct.Did, Op{Type: OpTypeCreate, Collection: coll, Rkey: strPtr("c"), Record: rmPostRecord("c")})
		})
	}
}
