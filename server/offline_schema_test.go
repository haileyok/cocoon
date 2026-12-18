package server

import (
	"fmt"
	"testing"
)

// The offline commands may run before any server of this version has, so on a
// database that doesn't have the newest columns yet.
func TestOfflineCommandsOnAnOlderSchema(t *testing.T) {
	s := newTestServer(t)
	s.evtman = s.newTestEvtman(t)
	s.repoman = NewRepoMan(s)
	did := gcCreateChurnedRepo(t, s)
	gcInsertGarbageBlocks(t, s, did, 3)
	for _, column := range []string{"since_floor", "kem_key", "deactivated_at", "agent", "agent_principal", "checked_rev"} {
		if err := s.db.Client().Exec("ALTER TABLE repos DROP COLUMN " + column).Error; err != nil {
			t.Fatal(err)
		}
	}
	recommit := func(dryRun bool) error {
		r, err := RunRecommitMigration(t.Context(), s.db.Client(), RecommitOptions{Dids: []string{did}, DryRun: dryRun})
		if err != nil {
			return err
		}
		return r[0].Err
	}
	gc := func(dryRun bool) error {
		r, err := RunRepoGcMigration(t.Context(), s.db.Client(), RepoGcOptions{Dids: []string{did}, DryRun: dryRun})
		if err == nil && r[0].Err == nil && r[0].RemovedBlocks != 3 {
			return fmt.Errorf("%d blocks to remove, want 3", r[0].RemovedBlocks)
		}
		if err != nil {
			return err
		}
		return r[0].Err
	}
	for name, err := range map[string]error{"recommit, dry run": recommit(true), "repo-gc, dry run": gc(true)} {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := gc(false); err != nil {
		t.Errorf("repo-gc: %v", err)
	}
	if err := recommit(false); err != nil {
		t.Errorf("recommit: %v", err)
	}
}
