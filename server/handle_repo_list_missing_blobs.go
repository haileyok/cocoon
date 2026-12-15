package server

import (
	"fmt"
	"sort"
	"strconv"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/haileyok/cocoon/models"
	"github.com/jcalabro/atmos/cbor"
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
	logger := s.logger.With("name", "handleListMissingBlos")

	urepo := e.Get("repo").(*models.RepoActor)

	limitStr := e.QueryParam("limit")
	cursor := e.QueryParam("cursor")

	limit := 500
	if limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil && l > 0 && l <= 1000 {
			limit = l
		}
	}

	var records []models.Record
	if err := s.db.Raw(ctx, "SELECT * FROM records WHERE did = ?", nil, urepo.Repo.Did).Scan(&records).Error; err != nil {
		logger.Error("failed to get records for listMissingBlobs", "error", err)
		return helpers.ServerError(e, nil)
	}

	type blobRef struct {
		cid       cbor.CID
		recordUri string
	}
	var allBlobRefs []blobRef

	for _, rec := range records {
		blobs := getBlobsFromRecord(rec.Value)
		recordUri := fmt.Sprintf("at://%s/%s/%s", urepo.Repo.Did, rec.Nsid, rec.Rkey)
		for _, b := range blobs {
			allBlobRefs = append(allBlobRefs, blobRef{cid: b.Ref.CID(), recordUri: recordUri})
		}
	}
	sort.SliceStable(allBlobRefs, func(i, j int) bool {
		return allBlobRefs[i].cid.String() < allBlobRefs[j].cid.String()
	})

	missingBlobs := make([]ComAtprotoRepoListMissingBlobsRecordBlob, 0)
	seenCids := make(map[string]bool)

	for _, ref := range allBlobRefs {
		cidStr := ref.cid.String()

		if seenCids[cidStr] {
			continue
		}

		if cursor != "" && cidStr <= cursor {
			continue
		}
		seenCids[cidStr] = true

		var count int64
		if err := s.db.Raw(ctx, "SELECT COUNT(*) FROM blobs WHERE did = ? AND cid = ?", nil, urepo.Repo.Did, ref.cid.Bytes()).Scan(&count).Error; err != nil {
			logger.Error("failed to check blob availability", "error", err)
			return helpers.ServerError(e, nil)
		}

		if count == 0 {
			missingBlobs = append(missingBlobs, ComAtprotoRepoListMissingBlobsRecordBlob{
				Cid:       cidStr,
				RecordUri: ref.recordUri,
			})

			if len(missingBlobs) >= limit {
				break
			}
		}
	}

	var nextCursor *string
	if len(missingBlobs) > 0 && len(missingBlobs) >= limit {
		lastCid := missingBlobs[len(missingBlobs)-1].Cid
		nextCursor = &lastCid
	}

	return e.JSON(200, ComAtprotoRepoListMissingBlobsResponse{
		Cursor: nextCursor,
		Blobs:  missingBlobs,
	})
}

func getBlobsFromRecord(data []byte) []lexdata.Blob {
	if len(data) == 0 {
		return nil
	}

	decoded, err := lexdata.DecodeStoredRecord(data)
	if err != nil {
		return nil
	}

	return lexdata.ExtractBlobs(decoded)
}
