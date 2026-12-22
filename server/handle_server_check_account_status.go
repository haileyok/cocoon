package server

import (
	"fmt"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

type ComAtprotoServerCheckAccountStatusResponse struct {
	Activated          bool   `json:"activated"`
	ValidDid           bool   `json:"validDid"`
	RepoCommit         string `json:"repoCommit"`
	RepoRev            string `json:"repoRev"`
	RepoBlocks         int64  `json:"repoBlocks"`
	IndexedRecords     int64  `json:"indexedRecords"`
	PrivateStateValues int64  `json:"privateStateValues"`
	ExpectedBlobs      int64  `json:"expectedBlobs"`
	ImportedBlobs      int64  `json:"importedBlobs"`
}

func (s *Server) handleServerCheckAccountStatus(e echo.Context) error {
	ctx := e.Request().Context()
	urepo := e.Get("repo").(*models.RepoActor)
	did := urepo.Repo.Did

	if err := s.indexPublicBlobs(ctx, did); err != nil {
		return xrpc.Write(e, err)
	}
	type counts struct {
		Root           []byte
		Rev            string
		RepoBlocks     int64
		Recent         []byte
		IndexedRecords int64
		ExpectedBlobs  int64
		ImportedBlobs  int64
	}
	repo, err := readRepo(ctx, s, did, func() (repo counts, err error) {
		// One statement, so that the counts are those of the commit.
		err = s.db.Raw(ctx, `SELECT root, rev,
		(SELECT COUNT(*) FROM blocks WHERE blocks.did = repos.did) AS repo_blocks,
		(SELECT data FROM recent_blocks WHERE recent_blocks.did = repos.did AND recent_blocks.root = repos.root) AS recent,
		(SELECT COUNT(*) FROM records WHERE records.did = repos.did) AS indexed_records,
		(SELECT COUNT(DISTINCT blob_cid) FROM public_blob_refs WHERE public_blob_refs.did = repos.did) AS expected_blobs,
		(SELECT COUNT(DISTINCT cid) FROM blobs WHERE blobs.did = repos.did AND LENGTH(cid) > 0) AS imported_blobs
		FROM repos WHERE did = ?`, nil, did).Scan(&repo).Error
		return repo, err
	})
	if err != nil {
		return xrpc.Write(e, fmt.Errorf("counting what %s has: %w", did, err))
	}
	if len(repo.Recent) == 0 {
		if err := headStored(ctx, s.db, did); err != nil {
			return xrpc.Write(e, fmt.Errorf("counting the blocks of %s: %w", did, err))
		}
	} else {
		n, err := s.countRecentBlocks(ctx, did, repo.Root, repo.Recent)
		if err != nil {
			return xrpc.Write(e, fmt.Errorf("counting the recent blocks of %s: %w", did, err))
		}
		repo.RepoBlocks += n
	}
	root, err := repoRootCID(repo.Root)
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("reading the root of %s: %w", did, err))
	}
	return e.JSON(200, ComAtprotoServerCheckAccountStatusResponse{
		Activated:      urepo.Repo.Active(),
		ValidDid:       s.validAccountDID(ctx, urepo),
		RepoCommit:     root.String(),
		RepoRev:        repo.Rev,
		RepoBlocks:     repo.RepoBlocks,
		IndexedRecords: repo.IndexedRecords,
		ExpectedBlobs:  repo.ExpectedBlobs,
		ImportedBlobs:  repo.ImportedBlobs,
	})
}
