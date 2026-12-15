package server

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/plc"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/labstack/echo/v4"
)

type ComAtprotoSubmitPlcOperationRequest struct {
	Operation plc.Operation `json:"operation"`
}

func (s *Server) handleSubmitPlcOperation(e echo.Context) error {
	logger := s.logger.With("name", "handleIdentitySubmitPlcOperation")

	repo := e.Get("repo").(*models.RepoActor)

	var req ComAtprotoSubmitPlcOperationRequest
	if err := e.Bind(&req); err != nil {
		logger.Error("error binding", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := e.Validate(req); err != nil {
		return helpers.InputError(e, nil)
	}
	if !strings.HasPrefix(repo.Repo.Did, "did:plc:") {
		return helpers.InputError(e, nil)
	}

	op := req.Operation

	k, err := atcrypto.ParsePrivateK256(repo.SigningKey)
	if err != nil {
		logger.Error("error parsing key", "error", err)
		return helpers.ServerError(e, nil)
	}
	kemDidKey, err := accountKemDIDKey(repo.Repo)
	if err != nil {
		logger.Error("error parsing kem key", "error", err)
		return helpers.ServerError(e, nil)
	}
	required, err := s.plcClient.CreateDidCredentials(k, kemDidKey, "", repo.Actor.Handle)
	if err != nil {
		logger.Error("error crating did credentials", "error", err)
		return helpers.ServerError(e, nil)
	}

	for _, expectedKey := range required.RotationKeys {
		if !slices.Contains(op.RotationKeys, expectedKey) {
			return helpers.InputError(e, nil)
		}
	}
	if op.Services["atproto_pds"].Type != "AtprotoPersonalDataServer" {
		return helpers.InputError(e, nil)
	}
	if op.Services["atproto_pds"].Endpoint != required.Services["atproto_pds"].Endpoint {
		return helpers.InputError(e, nil)
	}
	if op.VerificationMethods["atproto"] != required.VerificationMethods["atproto"] {
		return helpers.InputError(e, nil)
	}
	if msg, err := s.checkOpKemKey(e.Request().Context(), repo.Repo.Did, op.VerificationMethods["atproto_kem"], kemDidKey); err != nil {
		logger.Error("error reading did data", "error", err)
		return helpers.ServerError(e, nil)
	} else if msg != "" {
		return e.JSON(400, map[string]string{"error": "IncorrectKemKey", "message": msg})
	}
	if len(op.AlsoKnownAs) == 0 || op.AlsoKnownAs[0] != required.AlsoKnownAs[0] {
		// Reference parity: alsoKnownAs.at(0) must be at://<current handle>.
		// The empty case is a 400 (the reference's .at(0) returns undefined and
		// fails the same check), not an index-out-of-range panic.
		return helpers.InputError(e, nil)
	}

	if err := s.plcClient.SendOperation(e.Request().Context(), repo.Repo.Did, &op); err != nil {
		// PLC rejected the operation (e.g. bad signature, wrong prev, or a
		// tombstoned DID). The reference surfaces PlcClientError; returning
		// it raw would echo the PLC body, so log and 500 without state changes.
		logger.Error("plc rejected operation", "error", err)
		return helpers.ServerError(e, nil)
	}

	if err := s.passport.BustDoc(context.TODO(), repo.Repo.Did); err != nil {
		logger.Warn("error busting did doc", "error", err)
	}

	s.evtman.AddEvent(context.TODO(), &firehose.Event{
		RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{
			DID:  repo.Repo.Did,
			Seq:  time.Now().UnixMicro(), // TODO: no
			Time: time.Now().Format(httpclient.ISO8601),
		},
	})

	return nil
}

// checkOpKemKey returns why an operation's #atproto_kem key is refused, if it
// is. Once the spaces migration is complete, every key this PDS holds is
// published, so an operation must keep it. Until then, an operation may omit
// it, so that inbound migrations from tools that build their own operation
// still work, unless that would drop the key the document lists now.
func (s *Server) checkOpKemKey(ctx context.Context, did, opKemKey, ourKemKey string) (string, error) {
	if s.config.SpacesMigration.State == spacesMigrationComplete {
		switch {
		case opKemKey == ourKemKey:
			return "", nil
		case opKemKey == "":
			return "Operation would remove the KEM key", nil
		default:
			return "Incorrect KEM key", nil
		}
	}
	if opKemKey == "" {
		current, err := s.plcClient.GetData(ctx, did)
		if err != nil {
			return "", err
		}
		if k := current.VerificationMethods["atproto_kem"]; k != "" && k == ourKemKey {
			return "Operation would remove the KEM key", nil
		}
		return "", nil
	}
	if opKemKey != ourKemKey {
		return "Incorrect KEM key", nil
	}
	return "", nil
}
