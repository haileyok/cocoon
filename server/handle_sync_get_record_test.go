package server

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos/cbor"
	atcrypto "github.com/jcalabro/atmos/crypto"
	amst "github.com/jcalabro/atmos/mst"
	arepo "github.com/jcalabro/atmos/repo"
)

// verifyRecordProofCAR checks a sync.getRecord CAR the way a consumer does:
// every block hashes to its CID (the CAR reader checks), the root is a commit
// signed by the account's key, and a lookup of key over the CAR's blocks
// alone succeeds. It returns the record CID the proof shows, nil for absent.
func verifyRecordProofCAR(t *testing.T, car []byte, signingKey []byte, key string) (*cbor.CID, *amst.MemBlockStore, cbor.CID) {
	t.Helper()
	store, root, err := arepo.LoadBlocksFromCAR(bytes.NewReader(car))
	if err != nil {
		t.Fatalf("load CAR: %v", err)
	}
	commitData, err := store.GetBlock(root)
	if err != nil {
		t.Fatalf("CAR lacks its root commit: %v", err)
	}
	commit, err := arepo.DecodeCommitCBOR(commitData)
	if err != nil {
		t.Fatalf("decode commit: %v", err)
	}
	k, err := atcrypto.ParsePrivateK256(signingKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := commit.VerifySignature(k.PublicKey()); err != nil {
		t.Fatalf("commit signature: %v", err)
	}
	got, err := amst.LoadTree(store, commit.Data).Get(key)
	if err != nil {
		t.Fatalf("lookup %s over the proof: %v", key, err)
	}
	return got, store, commit.Data
}

func TestSyncGetRecordProofs(t *testing.T) {
	s, acct := endpointTestServer(t)
	s.repoman = NewRepoMan(s)
	s.evtman = s.newTestEvtman(t)
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)

	get := func(did, collection, rkey string) (int, []byte) {
		w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRecord?did="+did+"&collection="+collection+"&rkey="+rkey, "", nil)
		return w.Code, w.Body.Bytes()
	}

	// An empty repo proves any key absent with its one (empty) node.
	if code, body := get(acct.Did, "app.bsky.feed.post", "nothing"); code != 200 {
		t.Fatalf("empty repo: %d %s", code, body)
	} else if got, _, _ := verifyRecordProofCAR(t, body, acct.SigningKey, "app.bsky.feed.post/nothing"); got != nil {
		t.Fatalf("empty repo proves %s present", got)
	}

	// Enough records for a tree several nodes deep.
	var ops []Op
	for i := range 120 {
		ops = append(ops, Op{Type: OpTypeCreate, Collection: "app.bsky.feed.post", Rkey: strPtr(fmt.Sprintf("r%03d", i*2)), Record: rmPostRecord(fmt.Sprint(i))})
	}
	mustApply(t, s, acct.Did, ops...)

	var full int64
	if err := s.db.Raw(t.Context(), "SELECT COUNT(*) FROM blocks WHERE did = ?", nil, acct.Did).Scan(&full).Error; err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		collection, rkey string
		present          bool
	}{
		{"app.bsky.feed.post", "r010", true},
		{"app.bsky.feed.post", "r238", true},
		{"app.bsky.feed.post", "r011", false}, // between two keys
		{"app.bsky.feed.post", "r999", false}, // after the last key
		{"app.bsky.feed.like", "r010", false}, // before the first key
		{"app.bsky.graph.follow", "x", false}, // after every key
	} {
		key := tc.collection + "/" + tc.rkey
		t.Run(key, func(t *testing.T) {
			code, body := get(acct.Did, tc.collection, tc.rkey)
			if code != 200 {
				t.Fatalf("status %d: %s", code, body)
			}
			got, store, data := verifyRecordProofCAR(t, body, acct.SigningKey, key)
			if !tc.present {
				if got != nil {
					t.Fatalf("absent key proven present: %s", got)
				}
			} else {
				var rec models.Record
				if err := s.db.Raw(t.Context(), "SELECT * FROM records WHERE did = ? AND nsid = ? AND rkey = ?", nil, acct.Did, tc.collection, tc.rkey).Scan(&rec).Error; err != nil {
					t.Fatal(err)
				}
				if got == nil || got.String() != rec.Cid {
					t.Fatalf("proof shows %v, stored %s", got, rec.Cid)
				}
				if _, err := store.GetBlock(*got); err != nil {
					t.Fatalf("record block missing: %v", err)
				}
			}

			// The proof is a path, not the repo, and every MST node in it is
			// needed: without any one of them the lookup fails.
			var nodes []cbor.CID
			for c := range store.All() {
				if c != root(t, body) && (got == nil || c != *got) {
					nodes = append(nodes, c)
				}
			}
			if len(nodes) == 0 || int64(len(nodes)) >= full/2 {
				t.Fatalf("proof has %d MST nodes of the repo's %d blocks", len(nodes), full)
			}
			t.Logf("%d MST nodes in proof, %d blocks in repo", len(nodes), full)
			for _, drop := range nodes {
				pruned := amst.NewMemBlockStore()
				for c, b := range store.All() {
					if c != drop {
						_ = pruned.PutBlock(c, b)
					}
				}
				if _, err := amst.LoadTree(pruned, data).Get(key); err == nil {
					t.Fatalf("lookup succeeds without node %s", drop)
				}
			}
		})
	}

	// Unknown DIDs and bad parameters are request errors, not 500s.
	if code, body := get("did:plc:unknownunknownunknown", "app.bsky.feed.post", "r010"); code != 400 || !bytes.Contains(body, []byte("RepoNotFound")) {
		t.Fatalf("unknown did: %d %s", code, body)
	}
	for _, q := range [][3]string{{"", "app.bsky.feed.post", "r010"}, {acct.Did, "not an nsid", "r010"}, {acct.Did, "app.bsky.feed.post", ""}, {acct.Did, "app.bsky.feed.post", ".."}} {
		w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRecord?did="+url.QueryEscape(q[0])+"&collection="+url.QueryEscape(q[1])+"&rkey="+url.QueryEscape(q[2]), "", nil)
		if w.Code != 400 || errorName(w) != "InvalidRequest" {
			t.Fatalf("%v: %d %s", q, w.Code, w.Body.String())
		}
	}

	// An account with no commit yet has no repo to prove anything against.
	other := s.createTestAccount(t, "rootless.pds.test")
	if code, body := get(other.Did, "app.bsky.feed.post", "r010"); code != 400 {
		t.Fatalf("rootless repo: %d %s", code, body)
	}
}

// root returns the CAR's root CID.
func root(t *testing.T, car []byte) cbor.CID {
	t.Helper()
	_, r, err := arepo.LoadBlocksFromCAR(bytes.NewReader(car))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A public read of a DID with no account answers RepoNotFound without
// leaving a write lock behind for it: anyone can name any DID, so a lock
// retained per unknown DID would grow without bound. (Ported from #321.)
func TestSyncGetRecordUnknownRepo(t *testing.T) {
	s, _ := endpointTestServer(t)
	s.repoman = NewRepoMan(s)
	const did = "did:web:unknown.test"
	w := serve(s, http.MethodGet, "/xrpc/com.atproto.sync.getRecord?did="+did+"&collection=app.bsky.feed.post&rkey=one", "", nil)
	if w.Code != http.StatusBadRequest || errorName(w) != "RepoNotFound" {
		t.Fatalf("unknown repo: %d %s", w.Code, w.Body.String())
	}
	if _, ok := s.repoWriteLocks.Load(did); ok {
		t.Fatal("retained a lock for an unknown repo")
	}
}
