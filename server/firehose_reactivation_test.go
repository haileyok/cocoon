package server

import (
	"context"
	"testing"

	"gitlab.com/yawning/secp256k1-voi/secec"

	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/repomodel"
)

// relayView follows a server's event stream as a Sync 1.1 relay does,
// verifying every event.
type relayView struct {
	t        *testing.T
	evts     <-chan *firehose.Event
	consumer *repomodel.Consumer
}

func newRelayView(t *testing.T, s *Server, acct *testAccount) *relayView {
	t.Helper()
	key, err := secec.NewPrivateKey(acct.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	evts, cancel, err := s.evtman.Subscribe(context.Background(), "relay", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cancel)
	return &relayView{t, evts, repomodel.NewConsumer(func(string) *secec.PublicKey { return key.PublicKey() })}
}

// follow verifies every event sent so far and returns their types.
func (v *relayView) follow() []string {
	v.t.Helper()
	var types []string
	for {
		select {
		case evt := <-v.evts:
			frame, err := evt.AppendFrame(nil)
			if err != nil {
				v.t.Fatal(err)
			}
			e, err := repomodel.ParseFrame(frame)
			if err != nil {
				v.t.Fatal(err)
			}
			if err := v.consumer.Apply(e); err != nil {
				v.t.Fatalf("a relay refuses the stream: %v", err)
			}
			types = append(types, e.Type)
		default:
			return types
		}
	}
}

func writeRecord(t *testing.T, s *Server, did, rkey, text string) {
	t.Helper()
	record := MarshalableMap{"$type": "app.bsky.feed.post", "text": text}
	if _, err := s.repoman.applyWrites(context.Background(), mustRepoActor(t, s, did).Repo,
		[]Op{{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: &rkey, Record: &record}}, nil, nil); err != nil {
		t.Fatal(err)
	}
}

// A deactivated account can still write locally, and those commits send no
// event. Whoever reactivates it has to announce the head it is at now, or
// the next #commit does not follow from what relays have. The admin endpoint
// sent only #account; the reference's accountManager.activateAccount sends
// #account, #identity and #sync from both endpoints.
func TestAdminReactivationAnnouncesHead(t *testing.T) {
	s := newSubscribeTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")
	root, rev := s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	relay := newRelayView(t, s, acct)
	if err := s.emitAccountStatus(context.Background(), acct.Did); err != nil {
		t.Fatal(err)
	}
	if err := s.emitRepoSync(context.Background(), acct.Did, rev, root); err != nil {
		t.Fatal(err)
	}
	writeRecord(t, s, acct.Did, "a", "active")
	relay.follow()

	subject := `{"subject":{"$type":"com.atproto.admin.defs#repoRef","did":"` + acct.Did + `"},"deactivated":{"applied":`
	for _, applied := range []string{"true", "false"} {
		if code, body := adminCall(t, s, "POST", "/xrpc/com.atproto.admin.updateSubjectStatus", subject+applied+`}}`); code != 200 {
			t.Fatalf("deactivated=%s: %d %s", applied, code, body)
		}
		if applied == "true" {
			relay.follow()
			writeRecord(t, s, acct.Did, "b", "while deactivated")
		}
	}
	got := relay.follow()
	writeRecord(t, s, acct.Did, "c", "active again")
	relay.follow()
	if want := []string{"#account", "#identity", "#sync"}; len(got) != 3 || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("reactivation sent %v, want %v", got, want)
	}
}
