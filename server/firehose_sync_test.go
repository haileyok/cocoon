package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/api/atproto"
	atp "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/models"
	"github.com/ipfs/go-cid"
	"github.com/ipld/go-car"
	"github.com/jcalabro/atmos"
	acomatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/atmos/cbor"
	atcrypto "github.com/jcalabro/atmos/crypto"
	amst "github.com/jcalabro/atmos/mst"
)

// Events share the repository database, as in production.
func (s *Server) newTestEvtmanPersister(t *testing.T) (*firehose.EventManager, *DbPersister) {
	t.Helper()
	p, err := NewDbPersister(s.db.Client(), time.Hour)
	if err != nil {
		t.Fatalf("new persister: %v", err)
	}
	s.evtpersister = p
	return firehose.NewEventManager(p), p
}

func (s *Server) newTestEvtman(t *testing.T) *firehose.EventManager {
	t.Helper()
	m, _ := s.newTestEvtmanPersister(t)
	return m
}

// seedGenesisRepo commits an empty repo for did and records it as the head.
func (s *Server) seedGenesisRepo(t *testing.T, did string, signingKey []byte) (cbor.CID, string) {
	t.Helper()
	bs := s.getBlockstore(context.Background(), did)
	r := &openedRepo{did: did, tree: amst.NewTree(bs), clock: atmos.NewTIDClock(0)}
	root, rev, err := commitRepo(bs, r, signingKey)
	if err != nil {
		t.Fatalf("commit genesis: %v", err)
	}
	if err := s.UpdateRepo(context.Background(), did, root, rev); err != nil {
		t.Fatalf("update repo: %v", err)
	}
	return root, rev
}

func TestSubscribeReposMsgType(t *testing.T) {
	cases := []struct {
		evt  *firehose.Event
		want string
	}{
		{&firehose.Event{RepoCommit: &acomatproto.SyncSubscribeRepos_Commit{}}, "#commit"},
		{&firehose.Event{RepoSync: &acomatproto.SyncSubscribeRepos_Sync{}}, "#sync"},
		{&firehose.Event{RepoIdentity: &acomatproto.SyncSubscribeRepos_Identity{}}, "#identity"},
		{&firehose.Event{RepoAccount: &acomatproto.SyncSubscribeRepos_Account{}}, "#account"},
		{&firehose.Event{RepoInfo: &acomatproto.SyncSubscribeRepos_Info{}}, "#info"},
	}
	for _, c := range cases {
		mt, ok := c.evt.MsgType()
		if !ok || mt != c.want {
			t.Fatalf("MsgType = (%q, ok=%v), want %q", mt, ok, c.want)
		}
	}
	if _, ok := (&firehose.Event{}).MsgType(); ok {
		t.Fatal("expected ok=false for an empty event")
	}
}

// TestApplyWritesEmitsPrevData asserts the #commit firehose event advertises
// the previous commit's MST root as prevData.
func TestApplyWritesEmitsPrevData(t *testing.T) {
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	s.repoman = NewRepoMan(s)
	acct := s.createTestAccount(t, "alice.pds.test")
	root, _ := s.seedGenesisRepo(t, acct.Did, acct.SigningKey)

	ctx := context.Background()
	urepo, err := s.getRepoActorByDid(ctx, acct.Did)
	if err != nil {
		t.Fatalf("getRepoActorByDid: %v", err)
	}

	evts, cancel, err := s.evtman.Subscribe(ctx, "test", func(*firehose.Event) bool { return true }, nil)
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	defer cancel()

	// capture the expected prevData before the write: the previous commit's
	// MST root. (The previous commit block itself is deleted once superseded,
	// matching the reference PDS, so it cannot be read back afterwards.)
	previous, err := readRepoCommit(s.getBlockstore(ctx, acct.Did), root)
	if err != nil {
		t.Fatalf("readRepoCommit: %v", err)
	}
	wantPrev := previous.Data

	rec := MarshalableMap{
		"$type":     "app.bsky.feed.post",
		"text":      "hello world",
		"createdAt": "2024-01-01T00:00:00Z",
	}
	if _, err := s.repoman.applyWrites(ctx, urepo.Repo, []Op{{
		Type:       OpTypeCreate,
		Collection: "app.bsky.feed.post",
		Record:     &rec,
	}}, nil, nil); err != nil {
		t.Fatalf("applyWrites: %v", err)
	}

	select {
	case evt := <-evts:
		if evt.RepoCommit == nil {
			t.Fatalf("expected a #commit event, got %+v", evt)
		}
		if !evt.RepoCommit.PrevData.HasVal() {
			t.Fatal("RepoCommit.PrevData is nil; want the previous commit's MST root")
		}
		if got := evt.RepoCommit.PrevData.Val().Link; got != wantPrev.String() {
			t.Fatalf("prevData = %s, want %s", got, wantPrev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for #commit event")
	}
}

func TestCommitSinceUsesPreviousCommit(t *testing.T) {
	for _, state := range []string{"normal", "malformed-database", "empty-database", "stale-database", "malformed-commit"} {
		t.Run(state, func(t *testing.T) {
			s, account := endpointTestServer(t)
			s.evtman = s.newTestEvtman(t)
			s.repoman = NewRepoMan(s)
			root, rev := s.seedGenesisRepo(t, account.Did, account.SigningKey)
			bs := s.getBlockstore(t.Context(), account.Did)
			previous, err := readRepoCommit(bs, root)
			if err != nil {
				t.Fatal(err)
			}
			wantSince := previous.Rev
			switch state {
			case "malformed-database":
				rev = badRev
			case "empty-database":
				rev = ""
			case "stale-database":
				rev = atmos.NewTID(1, 0).String()
			case "malformed-commit":
				previous.Rev = badRev
				key, err := atcrypto.ParsePrivateK256(account.SigningKey)
				if err != nil {
					t.Fatal(err)
				}
				if err := previous.Sign(key); err != nil {
					t.Fatal(err)
				}
				var b []byte
				root, b, err = repocore.EncodeCommit(previous)
				if err != nil {
					t.Fatal(err)
				}
				if err := bs.PutBlock(root, b); err != nil {
					t.Fatal(err)
				}
				rev, wantSince = badRev, ""
			}
			if err := s.UpdateRepo(t.Context(), account.Did, root, rev); err != nil {
				t.Fatal(err)
			}
			session, err := s.createSession(t.Context(), &mustRepoActor(t, s, account.Did).Repo)
			if err != nil {
				t.Fatal(err)
			}
			_, cursor := seedEvents(t, s, 1)
			wantPrevData := ipfscompatToIPFS(previous.Data)
			for _, text := range []string{"recovered", "next edit"} {
				w := httptest.NewRecorder()
				s.echo.ServeHTTP(w, repoSwapRequest(t, account.Did, session.AccessToken, "putRecord", map[string]any{
					"collection": "app.bsky.feed.post", "rkey": "one", "record": postRecord(text),
				}))
				if w.Code != http.StatusOK {
					t.Fatalf("write: %d %s", w.Code, w.Body.String())
				}
			}
			// Replay the persisted events over the public WebSocket endpoint.
			conn := dialSubscribeRepos(t, startSubscribeReposServer(t, s), &cursor)
			defer conn.Close()
			for range 2 {
				frame := readWSFrame(t, conn)
				if frame.header.MsgType != "#commit" {
					t.Fatalf("expected commit, got %q", frame.header.MsgType)
				}
				var event atproto.SyncSubscribeRepos_Commit
				if err := event.UnmarshalCBOR(bytes.NewReader(frame.body)); err != nil {
					t.Fatal(err)
				}
				if (wantSince == "" && event.Since != nil) || (wantSince != "" && (event.Since == nil || *event.Since != wantSince)) {
					got := "<null>"
					if event.Since != nil {
						got = *event.Since
					}
					t.Fatalf("since = %q, want previous commit revision %q (empty means null)", got, wantSince)
				}
				if event.PrevData == nil || cid.Cid(*event.PrevData) != wantPrevData {
					t.Fatal("previous tree root changed")
				}
				if _, err := atp.VerifyCommitMessage(t.Context(), &event); err != nil {
					t.Fatalf("Indigo commit verification: %v", err)
				}
				commit, _, err := atp.LoadCommitFromCAR(t.Context(), bytes.NewReader(event.Blocks))
				if err != nil {
					t.Fatal(err)
				}
				wantPrevData, wantSince = commit.Data, event.Rev
			}
		})
	}
}

// TestActivateAccountEmitsRepoSync asserts account activation broadcasts a
// #sync event announcing the repo's current head.
func TestActivateAccountEmitsRepoSync(t *testing.T) {
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	acct := s.createTestAccount(t, "bob.pds.test")
	attachStatusDID(t, s, acct, acct.Did, "valid")
	_, rev := s.seedGenesisRepo(t, acct.Did, acct.SigningKey)

	ctx := context.Background()
	urepo, err := s.getRepoActorByDid(ctx, acct.Did)
	if err != nil {
		t.Fatalf("getRepoActorByDid: %v", err)
	}

	evts, cancel, err := s.evtman.Subscribe(ctx, "test", func(*firehose.Event) bool { return true }, nil)
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	defer cancel()

	e, rec := newRequestContext(http.MethodPost, "/xrpc/com.atproto.server.activateAccount", "", nil)
	e.Set("repo", urepo)
	if err := s.handleServerActivateAccount(e); err != nil {
		t.Fatalf("handleServerActivateAccount: %v", err)
	}
	if rec.Code != 200 {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	deadline := time.After(3 * time.Second)
	for {
		select {
		case evt := <-evts:
			if evt.RepoSync == nil {
				continue
			}
			if evt.RepoSync.DID != acct.Did {
				t.Fatalf("sync did = %s, want %s", evt.RepoSync.DID, acct.Did)
			}
			if evt.RepoSync.Rev != rev {
				t.Fatalf("sync rev = %s, want %s", evt.RepoSync.Rev, rev)
			}
			if len(evt.RepoSync.Blocks) == 0 {
				t.Fatal("sync blocks are empty; want a CAR with the commit block")
			}
			return
		case <-deadline:
			t.Fatal("did not observe a #sync event after activation")
		}
	}
}

func TestInactiveWritesStayLocalUntilActivation(t *testing.T) {
	s, account := endpointTestServer(t)
	s.repoman = NewRepoMan(s)
	manager, persister := s.newTestEvtmanPersister(t)
	s.evtman = manager
	s.seedGenesisRepo(t, account.Did, account.SigningKey)
	attachStatusDID(t, s, account, account.Did, "valid")
	if err := s.db.Client().Model(&models.Repo{}).Where("did = ?", account.Did).Update("deactivated", true).Error; err != nil {
		t.Fatal(err)
	}
	session, err := s.createSession(context.Background(), &mustRepoActor(t, s, account.Did).Repo)
	if err != nil {
		t.Fatal(err)
	}
	send := func(nsid string, body any) *httptest.ResponseRecorder {
		t.Helper()
		data, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("POST", "/xrpc/com.atproto."+nsid, bytes.NewReader(data))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+session.AccessToken)
		w := httptest.NewRecorder()
		s.echo.ServeHTTP(w, r)
		return w
	}
	request := func(nsid string, body any) *httptest.ResponseRecorder {
		t.Helper()
		w := send(nsid, body)
		if w.Code != 200 {
			t.Fatalf("%s: %d %s", nsid, w.Code, w.Body.String())
		}
		return w
	}
	// A client cannot write to a deactivated repo, as in the reference PDS.
	refused := func(nsid string, body any) {
		t.Helper()
		if w := send(nsid, body); w.Code != 401 || !bytes.Contains(w.Body.Bytes(), []byte(`"AccountDeactivated"`)) {
			t.Fatalf("%s on a deactivated account: %d %s", nsid, w.Code, w.Body.String())
		}
	}
	// cocoon's own writers still stage writes in an inactive repo.
	stage := func(ops ...Op) []ApplyWriteResult {
		t.Helper()
		results, err := s.repoman.applyWrites(context.Background(), mustRepoActor(t, s, account.Did).Repo, ops, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return results
	}
	readEvents := func() []*firehose.Event {
		t.Helper()
		var got []*firehose.Event
		if err := persister.Playback(context.Background(), 0, func(evt *firehose.Event) error {
			got = append(got, evt)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		return got
	}
	write := ComAtprotoRepoPutRecordInput{Repo: account.Did, Collection: "app.bsky.feed.post", Rkey: "kept", Record: postRecord("draft")}
	before := mustRepoActor(t, s, account.Did)
	refused("repo.createRecord", write)
	refused("repo.putRecord", write)
	refused("repo.applyWrites", ComAtprotoRepoApplyWritesInput{Repo: account.Did, Writes: []ComAtprotoRepoApplyWritesItem{
		{Type: OpTypeCreate.String(), Collection: write.Collection, Rkey: "removed", Value: rmPostRecord("temporary")},
	}})
	refused("repo.deleteRecord", ComAtprotoRepoDeleteRecordInput{Repo: account.Did, Collection: write.Collection, Rkey: "removed"})
	if after := mustRepoActor(t, s, account.Did); !bytes.Equal(after.Root, before.Root) || after.Rev != before.Rev {
		t.Fatal("a refused write changed the repo")
	}
	stage(Op{Type: OpTypeCreate, Collection: write.Collection, Rkey: strPtr("kept"), Record: rmPostRecord("draft")})
	saved := stage(Op{Type: OpTypeUpdate, Collection: write.Collection, Rkey: strPtr("kept"), Record: rmPostRecord("staged")})[0]
	stage(Op{Type: OpTypeCreate, Collection: write.Collection, Rkey: strPtr("removed"), Record: rmPostRecord("temporary")})
	stage(Op{Type: OpTypeDelete, Collection: write.Collection, Rkey: strPtr("removed")})
	staged := mustRepoActor(t, s, account.Did)
	leaves := walkMstLeaves(t, s, account.Did)
	if staged.Active() || saved.Cid == nil || len(leaves) != 1 || leaves[write.Collection+"/kept"].String() != *saved.Cid {
		t.Fatal("inactive writes did not preserve the staged repository")
	}
	if got := readEvents(); len(got) != 0 {
		t.Fatalf("inactive writes published %d events", len(got))
	}
	request("server.activateAccount", map[string]any{})
	got := readEvents()
	if len(got) != 3 || got[0].RepoAccount == nil || !got[0].RepoAccount.Active || got[1].RepoIdentity == nil || got[2].RepoSync == nil {
		t.Fatalf("expected account, identity, sync after activation: %+v", got)
	}
	syncEvent := got[2].RepoSync
	if syncEvent.DID != account.Did || syncEvent.Rev != staged.Rev {
		t.Fatalf("activation did not announce staged revision: %+v", syncEvent)
	}
	cr, err := car.NewCarReader(bytes.NewReader(syncEvent.Blocks))
	if err != nil {
		t.Fatal(err)
	}
	if len(cr.Header.Roots) != 1 || !bytes.Equal(cr.Header.Roots[0].Bytes(), staged.Root) {
		t.Fatal("activation announced the wrong head")
	}
	write.Record = postRecord("public")
	request("repo.putRecord", write)
	got = readEvents()
	if len(got) != 4 || got[3].RepoCommit == nil || got[3].RepoCommit.Rev != currentRev(t, s, account.Did) {
		t.Fatal("active write did not publish its commit")
	}
	request("server.deactivateAccount", map[string]any{})
	write.Record = postRecord("private again")
	refused("repo.putRecord", write)
	got = readEvents()
	if len(got) != 5 || got[4].RepoAccount == nil || got[4].RepoAccount.Active {
		t.Fatal("writes after deactivation published an event")
	}
}
