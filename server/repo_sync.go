package server

import (
	"bytes"
	"context"
	"time"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/httpclient"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	"github.com/jcalabro/atmos/cbor"
)

// buildSyncCar serializes a single-block CAR containing the signed commit at
// root, read from did's store.
func (s *Server) buildSyncCar(ctx context.Context, did string, root cbor.CID) ([]byte, error) {
	blk, err := s.getBlockstore(ctx, did).GetBlock(root)
	if err != nil {
		return nil, err
	}
	return syncCar(root, blk)
}

// syncCar is the single-block CAR of the signed commit at root. The CAR
// header lists the commit CID as its first root, as required by the
// com.atproto.sync.subscribeRepos #sync event.
func syncCar(root cbor.CID, commit []byte) ([]byte, error) {
	buf := new(bytes.Buffer)
	hb, err := carutil.Header(root)
	if err != nil {
		return nil, err
	}
	if _, err := buf.Write(hb); err != nil {
		return nil, err
	}
	if err := carutil.WriteBlock(buf, root.Bytes(), commit); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// emitRepoSync broadcasts a #sync event announcing the repo's current head. Per
// Sync v1.1 this authoritatively advertises the repo's latest commit so relays
// can recover state without replaying the commit stream.
func (s *Server) emitRepoSync(ctx context.Context, did, rev string, root cbor.CID) error {
	blocks, err := s.buildSyncCar(ctx, did, root)
	if err != nil {
		return err
	}

	s.evtman.AddEvent(ctx, &firehose.Event{
		RepoSync: &comatproto.SyncSubscribeRepos_Sync{
			DID:    did,
			Rev:    rev,
			Blocks: blocks,
			Time:   httpclient.FormatISO8601(time.Now()),
		},
	})

	return nil
}
