package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/haileyok/cocoon/internal/db"
	"github.com/haileyok/cocoon/internal/firehose"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/models"
	"github.com/haileyok/cocoon/plc"
	comatproto "github.com/jcalabro/atmos/api/comatproto"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/labstack/echo/v4"
)

func (s *Server) handleSubmitPlcOperation(e echo.Context) error {
	var req struct {
		Operation json.RawMessage `json:"operation"`
	}
	if err := xrpc.Bind(e, "com.atproto.identity.submitPlcOperation", &req); err != nil {
		return xrpc.Write(e, err)
	}
	if err := s.submitPlcOperation(e.Request().Context(), e.Get("repo").(*models.RepoActor), req.Operation); err != nil {
		return xrpc.Write(e, plcError(err))
	}
	return e.NoContent(http.StatusOK)
}

// submitPlcOperation sends the PLC directory an operation that the account's
// owner had signed, and announces that the DID's document changed.
func (s *Server) submitPlcOperation(ctx context.Context, acct *models.RepoActor, raw json.RawMessage) error {
	op, err := parsePlcOperation(raw)
	if err != nil {
		return xrpc.ErrInvalidRequest("Invalid operation").Wrap(err)
	}
	if err := s.checkPlcOperation(ctx, acct, op); err != nil {
		return err
	}
	did := acct.Repo.Did
	if !strings.HasPrefix(did, "did:plc:") {
		return xrpc.ErrInvalidRequest("Only a did:plc can be changed with a PLC operation")
	}

	// From here on the client going away changes nothing.
	ctx = context.WithoutCancel(ctx)
	sendCtx, cancel := context.WithTimeout(ctx, plcSendTimeout)
	defer cancel()
	sendErr := s.plcClient.SendOperation(sendCtx, did, op)
	if sendErr != nil {
		// It can have been accepted all the same: only the answer was lost,
		// or this is a client trying again after announcing it failed.
		if accepted, err := s.isLastPlcOperation(ctx, did, op); err != nil || !accepted {
			return fmt.Errorf("sending the plc operation: %w", errors.Join(sendErr, err))
		}
	}

	if err := s.passport.BustDoc(ctx, did); err != nil {
		s.logger.Warn("error busting a did document", "did", did, "error", err)
	}
	// Without a handle, as in the reference: whoever receives it resolves the
	// DID again.
	if err := s.evtpersister.persistEvents(ctx, func(*db.DB) ([]*firehose.Event, error) {
		return []*firehose.Event{{RepoIdentity: &comatproto.SyncSubscribeRepos_Identity{
			DID: did, Time: httpclient.FormatISO8601(time.Now()),
		}}}, nil
	}); err != nil {
		return fmt.Errorf("announcing the plc operation: %w", err)
	}

	// Submitting an operation again is an error, as in the reference.
	var refused *plc.StatusError
	if errors.As(sendErr, &refused) {
		return sendErr
	}
	return nil
}

// isLastPlcOperation reports whether op is the newest in the DID's log.
func (s *Server) isLastPlcOperation(ctx context.Context, did string, op *plc.Operation) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, plcLookupTimeout)
	defer cancel()
	_, last, err := s.plcClient.GetLastOp(ctx, did)
	if err != nil {
		return false, err
	}
	cid, err := op.CID()
	return cid == last, err
}

// parsePlcOperation reads a signed operation, which must have every field and
// no others (did-plc's def.operation).
func parsePlcOperation(raw json.RawMessage) (*plc.Operation, error) {
	var fields struct {
		Type                *string                        `json:"type"`
		RotationKeys        *[]*string                     `json:"rotationKeys"`
		VerificationMethods *map[string]*string            `json:"verificationMethods"`
		AlsoKnownAs         *[]*string                     `json:"alsoKnownAs"`
		Services            *map[string]map[string]*string `json:"services"`
		Prev                json.RawMessage                `json:"prev"`
		Sig                 *string                        `json:"sig"`
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&fields); err != nil {
		return nil, err
	}
	switch {
	case fields.Type == nil || *fields.Type != "plc_operation":
		return nil, errors.New("type is not plc_operation")
	case fields.RotationKeys == nil || slices.Contains(*fields.RotationKeys, nil):
		return nil, errors.New("bad rotationKeys")
	case fields.AlsoKnownAs == nil || slices.Contains(*fields.AlsoKnownAs, nil):
		return nil, errors.New("bad alsoKnownAs")
	case fields.VerificationMethods == nil:
		return nil, errors.New("no verificationMethods")
	case fields.Services == nil:
		return nil, errors.New("no services")
	case fields.Prev == nil:
		return nil, errors.New("no prev")
	case fields.Sig == nil:
		return nil, errors.New("no sig")
	}
	for name, key := range *fields.VerificationMethods {
		if key == nil {
			return nil, fmt.Errorf("verification method %q is null", name)
		}
	}
	for name, service := range *fields.Services {
		if len(service) != 2 || service["type"] == nil || service["endpoint"] == nil {
			return nil, fmt.Errorf("bad service %q", name)
		}
	}
	var op plc.Operation
	return &op, json.Unmarshal(raw, &op)
}

// checkPlcOperation returns why op would break the account, if it would.
func (s *Server) checkPlcOperation(ctx context.Context, acct *models.RepoActor, op *plc.Operation) error {
	key, err := atcrypto.ParsePrivateK256(acct.SigningKey)
	if err != nil {
		return fmt.Errorf("parsing the signing key: %w", err)
	}
	kemKey, err := accountKemDIDKey(acct.Repo)
	if err != nil {
		return fmt.Errorf("parsing the kem key: %w", err)
	}
	want, err := s.plcClient.CreateDidCredentials(key, kemKey, "", acct.Handle)
	if err != nil {
		return err
	}
	for _, rotationKey := range want.RotationKeys {
		if !slices.Contains(op.RotationKeys, rotationKey) {
			return xrpc.ErrInvalidRequest("Rotation keys do not include server's rotation key")
		}
	}
	switch pds := op.Services["atproto_pds"]; {
	case pds.Type != "AtprotoPersonalDataServer":
		return xrpc.ErrInvalidRequest("Incorrect type on atproto_pds service")
	case pds.Endpoint != want.Services["atproto_pds"].Endpoint:
		return xrpc.ErrInvalidRequest("Incorrect endpoint on atproto_pds service")
	case op.VerificationMethods["atproto"] != want.VerificationMethods["atproto"]:
		return xrpc.ErrInvalidRequest("Incorrect signing key")
	}
	msg, err := s.checkOpKemKey(ctx, acct.Repo.Did, op.VerificationMethods["atproto_kem"], kemKey)
	if err != nil {
		return fmt.Errorf("reading the DID's data: %w", err)
	}
	if msg != "" {
		return xrpc.NewError(http.StatusBadRequest, "IncorrectKemKey", msg)
	}
	if len(op.AlsoKnownAs) == 0 || op.AlsoKnownAs[0] != want.AlsoKnownAs[0] {
		return xrpc.ErrInvalidRequest("Incorrect handle in alsoKnownAs")
	}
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
