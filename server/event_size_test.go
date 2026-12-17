package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// A #commit's blocks hold at most 2,000,000 bytes (the lexicon's maxLength),
// and relays drop one that is larger. The reference sends no block of a
// deleted record (repo.ts formatCommit, relevantBlocks), so a batch of
// deletes is always small. Sending them made a batch that deletes three
// large records an event no relay accepts.
func TestDeletingLargeRecordsFitsInAnEvent(t *testing.T) {
	// The blocks are sent on purpose (repocore.CommitCAR, and
	// TestApplyWritesFirehoseAfterRemovals asserts it), so stopping is a
	// decision to make first.
	t.Skip("known bug: #commit carries deleted records' blocks and can pass 2,000,000 bytes")
	s := newSubscribeTestServer(t)
	acct := s.createTestAccount(t, "alice.pds.test")
	s.seedGenesisRepo(t, acct.Did, acct.SigningKey)
	relay := newRelayView(t, s, acct)
	if err := s.setRepoDeactivated(context.Background(), acct.Did, false); err != nil {
		t.Fatal(err)
	}
	var deletes []Op
	for i := range 3 {
		rkey := fmt.Sprintf("large%d", i)
		writeRecord(t, s, acct.Did, rkey, strings.Repeat(fmt.Sprint(i), 900_000))
		deletes = append(deletes, Op{Type: OpTypeDelete, Collection: "app.bsky.feed.post", Rkey: &rkey})
	}
	relay.follow()
	if _, err := s.repoman.applyWrites(context.Background(), mustRepoActor(t, s, acct.Did).Repo, deletes, nil, nil); err != nil {
		t.Fatal(err)
	}
	relay.follow() // checks the size, and that the blocks prove the deletes
}
