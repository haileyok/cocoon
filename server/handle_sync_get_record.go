package server

import (
	"bytes"
	"context"
	"errors"

	"github.com/Azure/go-autorest/autorest/to"
	"github.com/haileyok/cocoon/internal/carutil"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/repocore"
	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/cbor"
	"github.com/jcalabro/atmos/mst"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
)

// handleSyncGetRecord serves a CAR proving one record's presence or absence
// under the repo's head commit. As in the reference PDS (sync/getRecord.ts,
// repo's getRecords), a record that isn't there is not an error: the CAR
// holds the commit and the MST nodes a lookup visits, which together prove
// the key absent. An unknown DID is RepoNotFound.
func (s *Server) handleSyncGetRecord(e echo.Context) error {
	ctx := e.Request().Context()
	logger := s.logger.With("name", "handleSyncGetRecord")

	did := e.QueryParam("did")
	collection := e.QueryParam("collection")
	rkey := e.QueryParam("rkey")
	if _, err := atmos.ParseDID(did); err != nil {
		return helpers.InputError(e, nil)
	}
	if _, err := atmos.ParseNSID(collection); err != nil {
		return helpers.InputError(e, nil)
	}
	if _, err := atmos.ParseRecordKey(rkey); err != nil {
		return helpers.InputError(e, nil)
	}

	// The head and its blocks are read in separate queries. A write that
	// commits in between deletes the old head's commit and the nodes and
	// records it replaced, and the proof hits a missing block. (A proof that
	// reads completely is a proof at one head: every block is reached by hash
	// from it.) On a missing block, read again holding the repo's write lock.
	// Every writer that deletes blocks holds it, so the second read can't
	// race one. Reads that don't race a write never take the lock.
	root, blocks, err := s.recordProofAtHead(ctx, did, collection+"/"+rkey)
	if errors.Is(err, mst.ErrBlockNotFound) {
		root, blocks, err = func() (cbor.CID, []carutil.Block, error) {
			unlock := s.lockRepoWrite(did)
			defer unlock()
			return s.recordProofAtHead(ctx, did, collection+"/"+rkey)
		}()
	}
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		return helpers.InputError(e, to.StringPtr("RepoNotFound"))
	case errors.Is(err, errNoRepoRoot):
		// No commit yet: the reference answers InvalidRequest "Could not
		// find repo" for an account without a repo root.
		return helpers.InputError(e, nil)
	case err != nil:
		logger.Error("error building record proof", "error", err)
		return helpers.ServerError(e, nil)
	}

	buf := new(bytes.Buffer)

	hb, err := carutil.Header(root)
	if err != nil {
		logger.Error("error encoding car header", "error", err)
		return helpers.ServerError(e, nil)
	}

	if _, err := buf.Write(hb); err != nil {
		logger.Error("error writing to car", "error", err)
		return helpers.ServerError(e, nil)
	}

	for _, blk := range blocks {
		if err := carutil.WriteBlock(buf, blk.CID.Bytes(), blk.Data); err != nil {
			logger.Error("error writing to car", "error", err)
			return helpers.ServerError(e, nil)
		}
	}

	return e.Stream(200, "application/vnd.ipld.car", bytes.NewReader(buf.Bytes()))
}

// errNoRepoRoot is an account that has no commit yet.
var errNoRepoRoot = errors.New("repo has no root")

// recordProofAtHead reads did's head and the blocks proving key's presence
// or absence under it. An unknown DID is gorm.ErrRecordNotFound.
func (s *Server) recordProofAtHead(ctx context.Context, did, key string) (cbor.CID, []carutil.Block, error) {
	urepo, err := s.getRepoActorByDid(ctx, did)
	if err != nil {
		return cbor.CID{}, nil, err
	}
	root, err := repoRootCID(urepo.Root)
	if err != nil {
		return cbor.CID{}, nil, errNoRepoRoot
	}
	blocks, _, err := repocore.RecordProof(s.getBlockstore(ctx, did), root, key)
	if err != nil {
		return cbor.CID{}, nil, err
	}
	return root, blocks, nil
}
