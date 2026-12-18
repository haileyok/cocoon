package server

import (
	"context"
	"fmt"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/labstack/echo/v4"
)

type ComAtprotoRepoListMissingBlobsResponse struct {
	Cursor *string                                    `json:"cursor,omitempty"`
	Blobs  []ComAtprotoRepoListMissingBlobsRecordBlob `json:"blobs"`
}

type ComAtprotoRepoListMissingBlobsRecordBlob struct {
	Cid       string `json:"cid"`
	RecordUri string `json:"recordUri"`
}

func (s *Server) handleListMissingBlobs(e echo.Context) error {
	ctx := e.Request().Context()
	did := e.Get("repo").(*models.RepoActor).Repo.Did

	params, err := xrpc.GetParams(e, "com.atproto.repo.listMissingBlobs")
	if err != nil {
		return xrpc.Write(e, err)
	}
	if err := s.indexPublicBlobs(ctx, did); err != nil {
		return xrpc.Write(e, err)
	}
	blobs, err := readRepo(ctx, s, did, func() ([]ComAtprotoRepoListMissingBlobsRecordBlob, error) {
		return s.missingBlobs(ctx, did, params.String("cursor"), params.Int("limit"))
	})
	if err != nil {
		return xrpc.Write(e, fmt.Errorf("listing the missing blobs of %s: %w", did, err))
	}
	resp := ComAtprotoRepoListMissingBlobsResponse{Blobs: blobs}
	if len(blobs) > 0 {
		resp.Cursor = &blobs[len(blobs)-1].Cid
	}
	return e.JSON(200, resp)
}

// missingBlobs returns up to limit blobs after cursor that the account's
// records name and it has not uploaded, each with one of the records.
func (s *Server) missingBlobs(ctx context.Context, did, cursor string, limit int) ([]ComAtprotoRepoListMissingBlobsRecordBlob, error) {
	// The index has CIDs as text and the uploads have them as bytes, so the
	// database can't compare them.
	var cids [][]byte
	if err := s.db.Raw(ctx, "SELECT cid FROM blobs WHERE did = ? AND cid IS NOT NULL", nil, did).Scan(&cids).Error; err != nil {
		return nil, err
	}
	stored := make(map[string]bool, len(cids))
	for _, c := range cids {
		stored[string(c)] = true
	}

	rows, err := s.db.Raw(ctx, "SELECT blob_cid, nsid, rkey FROM public_blob_refs WHERE did = ? AND blob_cid > ? ORDER BY blob_cid", nil, did, cursor).Rows()
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	missing := []ComAtprotoRepoListMissingBlobsRecordBlob{}
	last := ""
	for len(missing) < limit && rows.Next() {
		var text, nsid, rkey string
		if err := rows.Scan(&text, &nsid, &rkey); err != nil {
			return nil, err
		}
		if text == last {
			continue
		}
		last = text
		if c, err := cidutil.DecodeKey(text); err != nil {
			return nil, err
		} else if stored[string(c.Bytes())] {
			continue
		}
		missing = append(missing, ComAtprotoRepoListMissingBlobsRecordBlob{Cid: text, RecordUri: "at://" + did + "/" + nsid + "/" + rkey})
	}
	return missing, rows.Err()
}

// indexPublicBlobs completes the account's index of the blobs its records
// name. It is complete for every account that existed at startup or has
// written a record since; for the others it has next to nothing to do.
func (s *Server) indexPublicBlobs(ctx context.Context, did string) error {
	complete, err := readRepo(ctx, s, did, func() (complete bool, err error) {
		err = s.db.Raw(ctx, "SELECT complete FROM public_blob_indices WHERE did = ?", nil, did).Scan(&complete).Error
		return complete, err
	})
	if err != nil {
		return fmt.Errorf("reading the state of the blob index of %s: %w", did, err)
	}
	if complete {
		return nil
	}
	unlock, err := s.lockRepo(ctx, did)
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.preparePublicBlobIndex(ctx, did); err != nil {
		return fmt.Errorf("indexing the blobs of %s: %w", did, err)
	}
	return nil
}
