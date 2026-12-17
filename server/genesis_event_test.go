package server

import (
	"encoding/json"
	"testing"

	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos/cbor"
)

// TestGenesisCommitEvent compares a new account's #commit with the one the
// reference sends (sequencer/events.ts formatSeqCommit, for a commit with no
// writes): it follows nothing, so since is null and prevData is absent, and
// it carries the whole repo, which is a commit and an empty tree.
func TestGenesisCommitEvent(t *testing.T) {
	w := newSignupWorld(t, signupDBs(t, "sqlite")(), "new")
	defer w.stopRelay()
	did, failure := w.signUp(t.Context(), nil)
	if failure != "" {
		t.Fatal(failure)
	}
	repo := mustRepoActor(t, w.s, did)
	root, err := cbor.ParseCIDBytes(repo.Root)
	if err != nil {
		t.Fatal(err)
	}

	var rec models.EventRecord
	if err := w.s.db.Client().Where("did = ? AND type = ?", did, firehose.TypeCommit).First(&rec).Error; err != nil {
		t.Fatal(err)
	}
	evt, err := firehose.UnmarshalStored(rec.Type, rec.Data)
	if err != nil {
		t.Fatal(err)
	}
	c := evt.RepoCommit
	if c.Since.HasVal() || c.PrevData.HasVal() || len(c.Ops)+len(c.Blobs) != 0 || c.Rev != repo.Rev || c.Repo != did || c.Rebase || c.TooBig {
		b, _ := json.Marshal(c)
		t.Errorf("genesis commit event: %s", b)
	}
	// indigo, which many consumers use, must be able to read it.
	seen := toIndigoCommit(t, c)
	if seen.Since != nil || seen.PrevData != nil || seen.Commit.String() != root.String() {
		t.Errorf("indigo reads since %v, prevData %v, commit %s", seen.Since, seen.PrevData, seen.Commit)
	}
}
