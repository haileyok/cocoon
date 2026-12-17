package atmoscompat

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	comatproto "github.com/bluesky-social/indigo/api/atproto"
	indigorepo "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/bluesky-social/indigo/atproto/repo/mst"
	lexutil "github.com/bluesky-social/indigo/lex/util"
	"github.com/ipfs/go-cid"
	"gitlab.com/yawning/secp256k1-voi/secec"

	"github.com/haileyok/cocoon/internal/repomodel"
)

func modelCID(t *testing.T, c repomodel.CID) cid.Cid {
	t.Helper()
	out, err := cid.Cast([]byte(c))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestRepoModelAgreesWithIndigo checks internal/repomodel, the oracle of the
// model tests, against the relay's own code: the same tree for the same
// records, and the same verdict on a #commit, whether its blocks suffice for
// the inductive proof or not. The model may be stricter: next to a node that
// was not sent, indigo can guess where a deleted key was and let the final
// hash decide, while the model asks for the node.
func TestRepoModelAgreesWithIndigo(t *testing.T) {
	key, err := secec.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	seed := uint64(5)
	if v, err := strconv.ParseUint(os.Getenv("COCOON_MODEL_SEED"), 10, 64); err == nil {
		seed = v
	}
	t.Logf("COCOON_MODEL_SEED=%d", seed)
	r := rand.New(rand.NewPCG(seed, 6))
	value := func() repomodel.CID { return repomodel.SumCID(fmt.Append(nil, r.IntN(40))) }
	path := func() string { return fmt.Sprintf("com.example.coll%d/%x", r.IntN(3), r.IntN(300)) }
	accepted, refused, stricter := 0, 0, 0
	for i := range 1500 {
		before := map[string]repomodel.CID{}
		for range r.IntN(50) {
			before[path()] = value()
		}
		after := maps.Clone(before)
		for _, k := range slices.Sorted(maps.Keys(before)) {
			switch r.IntN(12) {
			case 0:
				delete(after, k)
			case 1:
				after[k] = value()
			}
		}
		for range r.IntN(4) {
			after[path()] = value()
		}

		old, _ := repomodel.BuildTree(before)
		root, nodes := repomodel.BuildTree(after)
		m := map[string]cid.Cid{}
		for k, c := range after {
			m[k] = modelCID(t, c)
		}
		tree, err := mst.LoadTreeFromMap(m)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := tree.RootCID(); err != nil || *got != modelCID(t, root) {
			t.Fatalf("%d: indigo's tree is %v (%v), the model's %s", i, got, err, root)
		}

		rev := repomodel.TID(uint64(time.Now().UnixMicro()), 0)
		head, commit, err := repomodel.SignCommit("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", rev, root, key)
		if err != nil {
			t.Fatal(err)
		}
		prevData := lexutil.LexLink(modelCID(t, old))
		msg := &comatproto.SyncSubscribeRepos_Commit{
			Repo: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", Rev: rev, Time: "2026-01-01T00:00:00.000Z",
			Commit: lexutil.LexLink(modelCID(t, head)), PrevData: &prevData,
		}
		blocks := []repomodel.Block{{CID: head, Data: commit}}
		given := repomodel.Blocks{}
		drop := r.IntN(4) // one time in four, every node is there
		for _, c := range slices.Sorted(maps.Keys(nodes)) {
			data := nodes[c]
			if drop > 0 && c != root && r.IntN(3) == 0 {
				continue
			}
			given[c] = data
			blocks = append(blocks, repomodel.Block{CID: c, Data: data})
		}
		var ops []repomodel.RepoOp
		add := func(action, path string, c, prev repomodel.CID) {
			ops = append(ops, repomodel.RepoOp{Action: action, Path: path, CID: c, Prev: prev})
			op := &comatproto.SyncSubscribeRepos_RepoOp{Action: action, Path: path}
			if c != "" {
				l := lexutil.LexLink(modelCID(t, c))
				op.Cid = &l
				if !slices.ContainsFunc(blocks, func(b repomodel.Block) bool { return b.CID == c }) {
					for n := range 40 {
						if data := fmt.Append(nil, n); c.Matches(data) {
							blocks = append(blocks, repomodel.Block{CID: c, Data: data})
							break
						}
					}
				}
			}
			if prev != "" {
				l := lexutil.LexLink(modelCID(t, prev))
				op.Prev = &l
			}
			msg.Ops = append(msg.Ops, op)
		}
		for _, k := range slices.Sorted(maps.Keys(after)) {
			c := after[k]
			switch prev := before[k]; prev {
			case c:
			case "":
				add("create", k, c, "")
			default:
				add("update", k, c, prev)
			}
		}
		for _, k := range slices.Sorted(maps.Keys(before)) {
			if after[k] == "" {
				add("delete", k, "", before[k])
			}
		}
		msg.Blocks = repomodel.WriteCAR([]repomodel.CID{head}, blocks)

		_, theirs := indigorepo.VerifyCommitMessage(context.Background(), msg)
		got, ours := repomodel.Invert(given, root, ops)
		if ours == nil && got != old {
			ours = fmt.Errorf("inverts to %s", got)
		}
		if theirs == nil && ours != nil && strings.Contains(ours.Error(), "insufficient proof") {
			stricter++
			continue
		}
		if (theirs == nil) != (ours == nil) {
			t.Fatalf("%d: %d of %d nodes given, ops %v\nindigo: %v\nmodel: %v", i, len(given), len(nodes), ops, theirs, ours)
		}
		if ours == nil {
			accepted++
		} else {
			refused++
		}
	}
	t.Logf("%d accepted, %d refused, the model stricter on %d", accepted, refused, stricter)
	if accepted < 100 || refused < 100 || stricter > 15 {
		t.Fatalf("%d accepted, %d refused, the model stricter on %d: the comparison says too little", accepted, refused, stricter)
	}
}
