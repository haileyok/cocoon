package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/plc"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/labstack/echo/v4"
)

type ComAtprotoSignPlcOperationRequest struct {
	Token        string    `json:"token"`
	RotationKeys *[]string `json:"rotationKeys"`
	AlsoKnownAs  *[]string `json:"alsoKnownAs"`
	// The lexicon allows any value in these two.
	VerificationMethods json.RawMessage `json:"verificationMethods"`
	Services            json.RawMessage `json:"services"`
}

type ComAtprotoSignPlcOperationResponse struct {
	Operation *plc.Operation `json:"operation"`
}

func (s *Server) handleSignPlcOperation(e echo.Context) error {
	var req ComAtprotoSignPlcOperationRequest
	if err := xrpc.Bind(e, "com.atproto.identity.signPlcOperation", &req); err != nil {
		return xrpc.Write(e, err)
	}
	op, err := s.signPlcOperation(e.Request().Context(), e.Get("repo").(*models.RepoActor), &req)
	if err != nil {
		return xrpc.Write(e, plcError(err))
	}
	return e.JSON(http.StatusOK, ComAtprotoSignPlcOperationResponse{Operation: op})
}

// signPlcOperation signs the next operation of the account's DID, with the
// changes in req, for someone with the code mailed to the account.
func (s *Server) signPlcOperation(ctx context.Context, acct *models.RepoActor, req *ComAtprotoSignPlcOperationRequest) (*plc.Operation, error) {
	did := acct.Repo.Did
	if req.Token == "" {
		return nil, xrpc.ErrInvalidRequest("email confirmation token required to sign PLC operations")
	}
	if !strings.HasPrefix(did, "did:plc:") {
		return nil, xrpc.ErrInvalidRequest("Only a did:plc has PLC operations")
	}
	// Before the code is used up.
	var verificationMethods map[string]string
	if req.VerificationMethods != nil {
		if err := json.Unmarshal(req.VerificationMethods, &verificationMethods); err != nil {
			return nil, xrpc.ErrInvalidRequest("Invalid verificationMethods").Wrap(err)
		}
	}
	var services map[string]identity.OperationService
	if req.Services != nil {
		if err := json.Unmarshal(req.Services, &services); err != nil {
			return nil, xrpc.ErrInvalidRequest("Invalid services").Wrap(err)
		}
	}
	if err := checkEmailCode(acct.PlcOperationCode, acct.PlcOperationCodeExpiresAt, req.Token); err != nil {
		return nil, err
	}

	// Atomically claim (consume) the token BEFORE building the operation.
	// The check above runs against this request's repo snapshot; a concurrent
	// request with the same token would pass the same check. A conditional
	// UPDATE that only matches the still-unconsumed, unexpired token ensures
	// exactly one request wins (fail-closed: a signing failure burns the
	// token, but the user can simply request a new one).
	claimed := s.db.Exec(ctx,
		"UPDATE repos SET plc_operation_code = NULL, plc_operation_code_expires_at = NULL WHERE did = ? AND plc_operation_code = ? AND plc_operation_code_expires_at > ?",
		nil, did, acct.PlcOperationCode, time.Now().UTC(),
	)
	if claimed.Error != nil {
		return nil, fmt.Errorf("using the code: %w", claimed.Error)
	}
	if claimed.RowsAffected != 1 {
		return nil, errCodeInvalid
	}

	lastOp, lastCid, err := s.plcClient.GetLastOp(ctx, did)
	if err != nil {
		return nil, fmt.Errorf("fetching the last plc operation of %s: %w", did, err)
	}
	if lastOp.Type == "plc_tombstone" {
		return nil, errDidTombstoned
	}
	op := plc.Operation{
		Type:                "plc_operation",
		VerificationMethods: lastOp.VerificationMethods,
		RotationKeys:        lastOp.RotationKeys,
		AlsoKnownAs:         lastOp.AlsoKnownAs,
		Services:            lastOp.Services,
		Prev:                &lastCid,
	}
	if verificationMethods != nil {
		op.VerificationMethods = verificationMethods
	}
	if req.RotationKeys != nil {
		op.RotationKeys = *req.RotationKeys
	}
	if req.AlsoKnownAs != nil {
		op.AlsoKnownAs = *req.AlsoKnownAs
	}
	if services != nil {
		op.Services = services
	}

	key, err := atcrypto.ParsePrivateK256(acct.SigningKey)
	if err != nil {
		return nil, fmt.Errorf("parsing the signing key: %w", err)
	}
	if err := s.plcClient.SignOp(key, &op); err != nil {
		return nil, fmt.Errorf("signing the plc operation: %w", err)
	}
	return &op, nil
}
