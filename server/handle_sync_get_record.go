package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/mst"
	"github.com/labstack/echo/v4"
)

// handleSyncGetRecord serves a CAR proving one record's presence or absence
// under the repo's head commit. As in the reference PDS (sync/getRecord.ts,
// repo's getRecords), a record that isn't there is not an error: the CAR
// holds the commit and the MST nodes a lookup visits, which together prove
// the key absent. An unknown DID is RepoNotFound.
func (s *Server) handleSyncGetRecord(e echo.Context) error {
	ctx := e.Request().Context()

	params, err := xrpc.GetParams(e, "com.atproto.sync.getRecord")
	if err != nil {
		return xrpc.Write(e, err)
	}
	did := params.String("did")
	key := params.String("collection") + "/" + params.String("rkey")
	repo, err := s.repoForRead(e, did)
	if err != nil {
		return xrpc.Write(e, err)
	}

	// The head and its blocks are read in separate queries. A write that
	// commits in between deletes the old head's commit and the nodes and
	// records it replaced, and the proof hits a missing block. (A proof that
	// reads completely is a proof at one head: every block is reached by hash
	// from it.) On a missing block, read again holding the repo's write lock.
	// Every writer that deletes blocks holds it, so the second read can't
	// race one. Reads that don't race a write never take the lock.
	root, blocks, err := s.recordProofAtHead(ctx, repo, key)
	if errors.Is(err, mst.ErrBlockNotFound) {
		root, blocks, err = func() (cbor.CID, []carutil.Block, error) {
			unlock := s.lockRepoWrite(did)
			defer unlock()
			repo, err := s.repoForRead(e, did)
			if err != nil {
				return cbor.CID{}, nil, err
			}
			return s.recordProofAtHead(ctx, repo, key)
		}()
	}
	if errors.Is(err, errNoRepoRoot) {
		return xrpc.InvalidRequest(e, "Could not find repo for DID: "+did)
	}
	if err != nil {
		return xrpc.Write(e, err)
	}

	hb, err := carutil.Header(root)
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("encoding CAR header: %w", err))
	}
	buf := bytes.NewBuffer(hb)
	for _, blk := range blocks {
		if err := carutil.WriteBlock(buf, blk.CID.Bytes(), blk.Data); err != nil {
			return xrpc.InternalError(e, fmt.Errorf("writing CAR: %w", err))
		}
	}
	return e.Blob(http.StatusOK, carType, buf.Bytes())
}

// recordProofAtHead reads the blocks proving key's presence or absence under
// repo's head.
func (s *Server) recordProofAtHead(ctx context.Context, repo *servedRepo, key string) (cbor.CID, []carutil.Block, error) {
	root, err := repo.head()
	if err != nil {
		return cbor.CID{}, nil, err
	}
	blocks, _, err := repocore.RecordProof(s.getBlockstore(ctx, repo.Did), root, key)
	if err != nil {
		return cbor.CID{}, nil, fmt.Errorf("building record proof: %w", err)
	}
	return root, blocks, nil
}
