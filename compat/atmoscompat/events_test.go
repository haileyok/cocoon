package atmoscompat

import (
	"bytes"
	"io"
	"testing"

	comatproto "github.com/bluesky-social/indigo/api/atproto"
	lexutil "github.com/bluesky-social/indigo/lex/util"
	acomatproto "github.com/jcalabro/atmos/api/comatproto"
)

type atmosFrame interface {
	UnmarshalCBOR([]byte) error
	MarshalCBOR() ([]byte, error)
}

// atmosRoundTrip decodes indigo's cbor-gen bytes (what cocoon stores in
// EventRecord.Data) with atmos and re-encodes them.
func atmosRoundTrip(t *testing.T, ib []byte, a atmosFrame) []byte {
	t.Helper()
	if err := a.UnmarshalCBOR(ib); err != nil {
		t.Fatalf("atmos cannot decode indigo bytes %x: %v", ib, err)
	}
	ab, err := a.MarshalCBOR()
	if err != nil {
		t.Fatalf("atmos re-encode: %v", err)
	}
	return ab
}

func marshalIndigo(t *testing.T, m interface{ MarshalCBOR(io.Writer) error }) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := m.MarshalCBOR(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestEventParity(t *testing.T) {
	c1 := lexutil.LexLink(dagCID([]byte("a")))
	c2 := lexutil.LexLink(dagCID([]byte("b")))
	since := "3l3qo2vutsw2a"
	handle := "alice.test"
	status := "takendown"
	msg := "hi"

	same := map[string]struct {
		ib []byte
		a  atmosFrame
	}{}
	add := func(name string, ib []byte, a atmosFrame) {
		same[name] = struct {
			ib []byte
			a  atmosFrame
		}{ib, a}
	}
	for name, ic := range map[string]*comatproto.SyncSubscribeRepos_Commit{
		"commit-full": {Repo: "did:plc:abc", Rev: "3l3qo2vutsw2b", Seq: 7, Since: &since, Time: "2026-12-14T00:00:00.000Z",
			Commit: c1, PrevData: &c2, Blocks: []byte{1, 2, 3}, Blobs: []lexutil.LexLink{},
			Ops: []*comatproto.SyncSubscribeRepos_RepoOp{
				{Action: "create", Path: "app.bsky.feed.post/3l3qo2vutsw2b", Cid: &c1},
				{Action: "update", Path: "app.bsky.feed.post/3l3qo2vutsw2c", Cid: &c1, Prev: &c2},
				{Action: "delete", Path: "app.bsky.feed.post/3l3qo2vutsw2d", Prev: &c2},
			}},
		"commit-blobs": {Repo: "did:plc:abc", Rev: "3l3qo2vutsw2b", Seq: 1, Time: "2026-12-14T00:00:00.000Z",
			Commit: c1, Blocks: []byte{1}, Blobs: []lexutil.LexLink{c1, c2}, Ops: []*comatproto.SyncSubscribeRepos_RepoOp{}},
		"commit-flags": {Repo: "did:plc:abc", Rev: "3l3qo2vutsw2b", Seq: 2, Time: "t", Commit: c1, Blocks: []byte{1},
			Blobs: []lexutil.LexLink{}, Ops: []*comatproto.SyncSubscribeRepos_RepoOp{}, TooBig: true, Rebase: true},
	} {
		add(name, marshalIndigo(t, ic), &acomatproto.SyncSubscribeRepos_Commit{})
	}
	for name, ev := range map[string]*comatproto.SyncSubscribeRepos_Identity{
		"identity-handle":    {Did: "did:plc:abc", Seq: 1, Time: "t", Handle: &handle},
		"identity-no-handle": {Did: "did:plc:abc", Seq: 1, Time: "t"},
	} {
		add(name, marshalIndigo(t, ev), &acomatproto.SyncSubscribeRepos_Identity{})
	}
	for name, ev := range map[string]*comatproto.SyncSubscribeRepos_Account{
		"account-status":    {Did: "did:plc:abc", Seq: 1, Time: "t", Status: &status},
		"account-no-status": {Did: "did:plc:abc", Seq: 1, Time: "t", Active: true},
	} {
		add(name, marshalIndigo(t, ev), &acomatproto.SyncSubscribeRepos_Account{})
	}
	add("sync", marshalIndigo(t, &comatproto.SyncSubscribeRepos_Sync{Did: "did:plc:abc", Rev: "3l3qo2vutsw2b", Seq: 1, Time: "t", Blocks: []byte{9}}),
		&acomatproto.SyncSubscribeRepos_Sync{})
	for name, ev := range map[string]*comatproto.SyncSubscribeRepos_Info{
		"info-msg":    {Name: "OutdatedCursor", Message: &msg},
		"info-no-msg": {Name: "OutdatedCursor"},
	} {
		add(name, marshalIndigo(t, ev), &acomatproto.SyncSubscribeRepos_Info{})
	}

	for name, tc := range same {
		t.Run(name, func(t *testing.T) {
			if ab := atmosRoundTrip(t, tc.ib, tc.a); !bytes.Equal(tc.ib, ab) {
				t.Fatalf("bytes differ\n indigo=%x\n atmos =%x", tc.ib, ab)
			}
		})
	}
}

// Known difference: indigo omits an empty blocks field on #commit, atmos
// always writes it (valid per the lexicon; decision 4 accepts it). Pin it, and
// require that nothing else changes: indigo re-reading atmos's bytes must
// reproduce the original exactly.
func TestEventEmptyBlocksKnownDifference(t *testing.T) {
	c1 := lexutil.LexLink(dagCID([]byte("a")))
	for name, ic := range map[string]*comatproto.SyncSubscribeRepos_Commit{
		"empty-blocks": {Repo: "did:plc:abc", Rev: "3l3qo2vutsw2b", Seq: 2, Time: "t", Commit: c1,
			Blobs: []lexutil.LexLink{}, Ops: []*comatproto.SyncSubscribeRepos_RepoOp{}, TooBig: true},
		"nil-slices": {Repo: "did:plc:abc", Rev: "3l3qo2vutsw2b", Seq: 3, Time: "t", Commit: c1},
	} {
		t.Run(name, func(t *testing.T) {
			ib := marshalIndigo(t, ic)
			ab := atmosRoundTrip(t, ib, &acomatproto.SyncSubscribeRepos_Commit{})
			if bytes.Equal(ib, ab) {
				t.Fatal("atmos now matches indigo for empty blocks; drop this known difference")
			}
			var back comatproto.SyncSubscribeRepos_Commit
			if err := back.UnmarshalCBOR(bytes.NewReader(ab)); err != nil {
				t.Fatalf("indigo cannot read atmos frame: %v", err)
			}
			if rb := marshalIndigo(t, &back); !bytes.Equal(rb, ib) {
				t.Fatalf("frames differ beyond blocks\n indigo=%x\n via atmos=%x", ib, rb)
			}
		})
	}
}
