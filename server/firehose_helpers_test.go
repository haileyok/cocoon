package server

import (
	"bytes"
	"testing"

	"github.com/bluesky-social/indigo/api/atproto"

	"github.com/haileyok/cocoon/internal/firehose"
	acomatproto "github.com/jcalabro/atmos/api/comatproto"
)

// toIndigoCommit re-reads a #commit body with indigo's decoder, so the tests
// verify what an indigo consumer sees rather than cocoon's own structs.
func toIndigoCommit(t testing.TB, c *acomatproto.SyncSubscribeRepos_Commit) *atproto.SyncSubscribeRepos_Commit {
	t.Helper()
	raw, err := c.MarshalCBOR()
	if err != nil {
		t.Fatalf("encode commit: %v", err)
	}
	var out atproto.SyncSubscribeRepos_Commit
	if err := out.UnmarshalCBOR(bytes.NewReader(raw)); err != nil {
		t.Fatalf("indigo decode commit: %v", err)
	}
	return &out
}

// serializeEvent returns the bytes the persister stores for evt.
func serializeEvent(evt *firehose.Event) ([]byte, error) {
	_, _, data, err := evt.MarshalStored()
	return data, err
}
