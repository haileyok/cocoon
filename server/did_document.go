package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	atcrypto "github.com/jcalabro/atmos/crypto"
)

// didDocument is what an account's DID says about where it lives.
type didDocument struct {
	endpoint   string
	signingKey string // did:key
	kemKey     string // did:key
	// rotationKeys is nil unless the DID has any.
	rotationKeys []string
	// kemKeyOptional: a did:web's owner publishes its KEM key, so it may omit
	// one.
	kemKeyOptional bool
}

// validAccountDID reports whether an account's DID document says it lives here.
func (s *Server) validAccountDID(ctx context.Context, repo *models.RepoActor) bool {
	return s.checkDIDDocument(ctx, repo) == nil
}

// checkDIDDocument returns what is wrong with an account's DID document for the
// account to be active here, in the words and order of the reference's
// assertValidDidDocumentForService. An error that isn't an *xrpc.Error means
// the document couldn't be read.
func (s *Server) checkDIDDocument(ctx context.Context, repo *models.RepoActor) error {
	key, err := atcrypto.ParsePrivateK256(repo.SigningKey)
	if err != nil {
		return fmt.Errorf("parsing the signing key: %w", err)
	}
	want, err := s.plcClient.CreateDidCredentials(key, "", "", repo.Handle)
	if err != nil {
		return err
	}
	doc, err := s.fetchDIDDocument(ctx, repo.Repo.Did)
	if err != nil {
		return err
	}
	if doc.rotationKeys != nil && !slices.Contains(doc.rotationKeys, want.RotationKeys[0]) {
		return xrpc.ErrInvalidRequest("Server rotation key not included in PLC DID data")
	}
	if doc.endpoint != want.Services["atproto_pds"].Endpoint {
		return xrpc.ErrInvalidRequest("DID document atproto_pds service endpoint does not match PDS public url")
	}
	if doc.signingKey != want.VerificationMethods["atproto"] {
		return xrpc.ErrInvalidRequest("DID document verification method does not match expected signing key")
	}
	// Until the spaces migration is complete, a KEM key held here may not be
	// published yet: a deactivated account's waits for its activation.
	if s.config.SpacesMigration.State != spacesMigrationComplete || doc.kemKeyOptional {
		return nil
	}
	kemKey, err := accountKemDIDKey(repo.Repo)
	if err != nil {
		return fmt.Errorf("parsing the kem key: %w", err)
	}
	if kemKey != "" && doc.kemKey != kemKey {
		return xrpc.ErrInvalidRequest("DID document verification method does not match expected KEM key")
	}
	return nil
}

func (s *Server) fetchDIDDocument(ctx context.Context, did string) (*didDocument, error) {
	if strings.HasPrefix(did, "did:plc:") {
		data, err := s.plcClient.GetData(ctx, did)
		if err != nil {
			return nil, err
		}
		if data.Did != did {
			return nil, fmt.Errorf("the PLC directory returned %q for %s", data.Did, did)
		}
		return &didDocument{
			endpoint:     data.Services["atproto_pds"].Endpoint,
			signingKey:   data.VerificationMethods["atproto"],
			kemKey:       data.VerificationMethods["atproto_kem"],
			rotationKeys: append([]string{}, data.RotationKeys...),
		}, nil
	}

	unresolved := xrpc.ErrInvalidRequest("Could not resolve DID")
	if !strings.HasPrefix(did, "did:web:") {
		return nil, unresolved
	}
	// Migration checks must not use the pre-cutover document from cache.
	doc, err := s.passport.FetchDoc(context.WithValue(ctx, "skip-cache", true), did)
	if err != nil {
		return nil, unresolved.Wrap(err)
	}
	if doc.Id != did {
		return nil, unresolved.Wrap(errors.New("the document is of " + doc.Id))
	}
	named := func(id, name string) bool { return id == name || id == did+name }
	didKey := func(name string) (string, bool) {
		i := slices.IndexFunc(doc.VerificationMethods, func(m identity.DidDocVerificationMethod) bool { return named(m.Id, name) })
		if i < 0 {
			return "", false
		}
		return "did:key:" + doc.VerificationMethods[i].PublicKeyMultibase, true
	}
	var out didDocument
	for _, service := range doc.Service {
		if named(service.Id, "#atproto_pds") && service.Type == "AtprotoPersonalDataServer" {
			out.endpoint = service.ServiceEndpoint
			break
		}
	}
	var hasKemKey bool
	out.signingKey, _ = didKey("#atproto")
	out.kemKey, hasKemKey = didKey("#atproto_kem")
	out.kemKeyOptional = !hasKemKey
	return &out, nil
}
