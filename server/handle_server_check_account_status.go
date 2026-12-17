package server

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	atcrypto "github.com/jcalabro/atmos/crypto"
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
		return xrpc.InternalError(e, err)
	}
	// One statement, so that the counts are those of the commit.
	var repo struct {
		Root           []byte
		Rev            string
		RepoBlocks     int64
		IndexedRecords int64
		ExpectedBlobs  int64
		ImportedBlobs  int64
	}
	if err := s.db.Raw(ctx, `SELECT root, rev,
		(SELECT COUNT(*) FROM blocks WHERE blocks.did = repos.did) AS repo_blocks,
		(SELECT COUNT(*) FROM records WHERE records.did = repos.did) AS indexed_records,
		(SELECT COUNT(DISTINCT blob_cid) FROM public_blob_refs WHERE public_blob_refs.did = repos.did) AS expected_blobs,
		(SELECT COUNT(DISTINCT cid) FROM blobs WHERE blobs.did = repos.did AND LENGTH(cid) > 0) AS imported_blobs
		FROM repos WHERE did = ?`, nil, did).Scan(&repo).Error; err != nil {
		return xrpc.InternalError(e, fmt.Errorf("counting what %s has: %w", did, err))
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

func (s *Server) validAccountDID(ctx context.Context, repo *models.RepoActor) bool {
	key, err := atcrypto.ParsePrivateK256(repo.SigningKey)
	if err != nil {
		return false
	}
	creds, err := s.plcClient.CreateDidCredentials(key, "", "", repo.Handle)
	if err != nil {
		return false
	}
	did := repo.Repo.Did
	if strings.HasPrefix(did, "did:plc:") {
		data, err := s.plcClient.GetData(ctx, did)
		return err == nil && data.Did == did &&
			data.Services["atproto_pds"] == creds.Services["atproto_pds"] &&
			data.VerificationMethods["atproto"] == creds.VerificationMethods["atproto"] &&
			slices.Contains(data.RotationKeys, creds.RotationKeys[0]) &&
			s.validDocKemKey(repo, data.VerificationMethods["atproto_kem"], false)
	}
	if !strings.HasPrefix(did, "did:web:") {
		return false
	}
	// Migration checks must not use the pre-cutover document from cache.
	doc, err := s.passport.FetchDoc(context.WithValue(ctx, "skip-cache", true), did)
	if err != nil || doc.Id != did {
		return false
	}
	var endpoint, signingKey, kemKey string
	hasKemKey := false
	for _, method := range doc.VerificationMethods {
		if method.Id == "#atproto_kem" || method.Id == did+"#atproto_kem" {
			kemKey = "did:key:" + method.PublicKeyMultibase
			hasKemKey = true
			break
		}
	}
	// A did:web's owner publishes its KEM key, so it may omit one.
	if !s.validDocKemKey(repo, kemKey, !hasKemKey) {
		return false
	}
	for _, service := range doc.Service {
		if (service.Id == "#atproto_pds" || service.Id == did+"#atproto_pds") && service.Type == "AtprotoPersonalDataServer" {
			endpoint = service.ServiceEndpoint
			break
		}
	}
	for _, method := range doc.VerificationMethods {
		if method.Id == "#atproto" || method.Id == did+"#atproto" {
			signingKey = "did:key:" + method.PublicKeyMultibase
			break
		}
	}
	return endpoint == creds.Services["atproto_pds"].Endpoint && signingKey == creds.VerificationMethods["atproto"]
}

// validDocKemKey checks the DID document's #atproto_kem key once the spaces
// migration is complete. Until then, a key this PDS holds may not be published
// yet: a deactivated account's waits for its activation.
func (s *Server) validDocKemKey(repo *models.RepoActor, docKemKey string, allowMissing bool) bool {
	if s.config.SpacesMigration.State != spacesMigrationComplete || allowMissing {
		return true
	}
	ours, err := accountKemDIDKey(repo.Repo)
	if err != nil {
		return false
	}
	return ours == "" || docKemKey == ours
}
