package plc

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/internal/lexdata"
	atcrypto "github.com/jcalabro/atmos/crypto"
)

type Client struct {
	h           *http.Client
	service     string
	pdsHostname string
	rotationKey *atcrypto.K256PrivateKey
}

type ClientArgs struct {
	H           *http.Client
	Service     string
	RotationKey []byte
	PdsHostname string
}

func NewClient(args *ClientArgs) (*Client, error) {
	if args.Service == "" {
		args.Service = identity.DefaultPlcURL
	}

	if args.H == nil {
		args.H = httpclient.Robust()
	}

	rk, err := atcrypto.ParsePrivateK256([]byte(args.RotationKey))
	if err != nil {
		return nil, err
	}

	return &Client{
		h:           args.H,
		service:     args.Service,
		rotationKey: rk,
		pdsHostname: args.PdsHostname,
	}, nil
}

func (c *Client) GetData(ctx context.Context, did string) (*identity.DidData, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.service+"/"+url.PathEscape(did)+"/data", nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.h.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, newStatusError("fetching PLC data", resp)
	}
	var data identity.DidData
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, err
	}
	return &data, nil
}

// CreateDID formats and signs a genesis operation. kemKey, if set, is the
// account's #atproto_kem did:key, published alongside its signing key.
// extraAka are alsoKnownAs entries published after the at:// handle (such as
// an ident.link agent-of declaration); callers validate them with
// ValidateExtraAlsoKnownAs.
func (c *Client) CreateDID(sigkey *atcrypto.K256PrivateKey, kemKey string, recovery string, handle string, extraAka ...string) (string, *Operation, error) {
	creds, err := c.CreateDidCredentials(sigkey, kemKey, recovery, handle)
	if err != nil {
		return "", nil, err
	}
	creds.AlsoKnownAs = append(creds.AlsoKnownAs, extraAka...)

	op := Operation{
		Type:                "plc_operation",
		VerificationMethods: creds.VerificationMethods,
		RotationKeys:        creds.RotationKeys,
		AlsoKnownAs:         creds.AlsoKnownAs,
		Services:            creds.Services,
		Prev:                nil,
	}

	if err := c.SignOp(sigkey, &op); err != nil {
		return "", nil, err
	}

	did, err := DidFromOp(&op)
	if err != nil {
		return "", nil, err
	}

	return did, &op, nil
}

// CreateDidCredentials is the DID document an account on this PDS should
// have. kemKey, if set, is its #atproto_kem did:key, which syncers use to
// establish shared secrets for space repo MACs.
func (c *Client) CreateDidCredentials(sigkey *atcrypto.K256PrivateKey, kemKey string, recovery string, handle string) (*DidCredentials, error) {
	pubsigkey := sigkey.PublicKey()

	pubrotkey := c.rotationKey.PublicKey()

	// todo
	rotationKeys := []string{pubrotkey.DIDKey()}
	if recovery != "" {
		rotationKeys = func(recovery string) []string {
			newRotationKeys := []string{recovery}
			for _, k := range rotationKeys {
				newRotationKeys = append(newRotationKeys, k)
			}
			return newRotationKeys
		}(recovery)
	}

	creds := DidCredentials{
		VerificationMethods: map[string]string{
			"atproto": pubsigkey.DIDKey(),
		},
		RotationKeys: rotationKeys,
		AlsoKnownAs: []string{
			"at://" + handle,
		},
		Services: map[string]identity.OperationService{
			"atproto_pds": {
				Type:     "AtprotoPersonalDataServer",
				Endpoint: "https://" + c.pdsHostname,
			},
		},
	}

	if kemKey != "" {
		creds.VerificationMethods["atproto_kem"] = kemKey
	}

	return &creds, nil
}

func (c *Client) SignOp(sigkey *atcrypto.K256PrivateKey, op *Operation) error {
	b, err := op.MarshalCBOR()
	if err != nil {
		return err
	}

	sig, err := c.rotationKey.HashAndSign(b)
	if err != nil {
		return err
	}

	op.Sig = base64.RawURLEncoding.EncodeToString(sig)

	return nil
}

func (c *Client) SendOperation(ctx context.Context, did string, op *Operation) error {
	return c.send(ctx, did, op)
}

// Tombstone retires did for good. prev is the CID of its latest operation.
// Only a DID this server created and never gave to anyone may be retired.
func (c *Client) Tombstone(ctx context.Context, did, prev string) error {
	op := map[string]any{"type": "plc_tombstone", "prev": prev}
	b, err := lexdata.EncodeCBOR(op)
	if err != nil {
		return err
	}
	sig, err := c.rotationKey.HashAndSign(b)
	if err != nil {
		return err
	}
	op["sig"] = base64.RawURLEncoding.EncodeToString(sig)
	return c.send(ctx, did, op)
}

func (c *Client) send(ctx context.Context, did string, op any) error {
	b, err := json.Marshal(op)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, "POST", c.service+"/"+url.QueryEscape(did), bytes.NewBuffer(b))
	if err != nil {
		return err
	}

	req.Header.Add("content-type", "application/json")

	resp, err := c.h.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	// Match the reference did-plc client, which throws PlcClientError for any
	// non-2xx response. Without this, a PLC-side rejection (bad signature,
	// wrong prev, tombstoned DID, ...) is reported as success and callers
	// mutate local state while PLC state is unchanged.
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return newStatusError("sending a PLC operation", resp)
	}

	if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, maxErrorBody)); err != nil {
		return fmt.Errorf("reading the answer to a PLC operation: %w", err)
	}
	return nil
}

// GetLastOp fetches the most recent operation from the DID's audit log. It
// mirrors the reference plcClient.getLastOp() used by signPlcOperation and
// updateHandle: routing the fetch through the client (rather than a hardcoded
// plc.directory URL) keeps the operation log source consistent with
// sendOperation, and lets deployments point at a PLC mirror.
func (c *Client) GetLastOp(ctx context.Context, did string) (*identity.DidLogEntry, string, error) {
	ustr := c.service + "/" + url.QueryEscape(did) + "/log/audit"

	req, err := http.NewRequestWithContext(ctx, "GET", ustr, nil)
	if err != nil {
		return nil, "", err
	}

	resp, err := c.h.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil, "", newStatusError("fetching the PLC log", resp)
	}

	var log identity.DidAuditLog
	if err := json.NewDecoder(resp.Body).Decode(&log); err != nil {
		return nil, "", err
	}

	if len(log) == 0 {
		return nil, "", fmt.Errorf("no operations in plc log")
	}

	for i := len(log) - 1; i >= 0; i-- {
		if log[i].Nullified {
			continue
		}
		op := normalizeDidLogEntry(log[i].Operation)
		return &op, log[i].Cid, nil
	}
	return nil, "", fmt.Errorf("no active operations in plc log")
}

// normalizeDidLogEntry converts deprecated legacy "create" genesis operations
// into the current plc_operation field layout so update callers see a uniform
// structure.
func normalizeDidLogEntry(op identity.DidLogEntry) identity.DidLogEntry {
	if op.Type != "create" {
		return op
	}
	endpoint := op.Service
	if endpoint != "" && !strings.HasPrefix(endpoint, "http://") && !strings.HasPrefix(endpoint, "https://") {
		endpoint = "https://" + endpoint
	}
	handle := op.Handle
	if handle != "" && !strings.HasPrefix(handle, "at://") {
		handle = "at://" + handle
	}
	var aka []string
	if handle != "" {
		aka = []string{handle}
	}
	return identity.DidLogEntry{
		Sig:  op.Sig,
		Prev: op.Prev,
		Type: "plc_operation",
		VerificationMethods: map[string]string{
			"atproto": op.SigningKey,
		},
		RotationKeys: []string{op.RecoveryKey, op.SigningKey},
		AlsoKnownAs:  aka,
		Services: map[string]identity.OperationService{
			"atproto_pds": {
				Type:     "AtprotoPersonalDataServer",
				Endpoint: endpoint,
			},
		},
	}
}

// StatusError is a PLC response with an unexpected status code.
type StatusError struct {
	StatusCode int
	// Message is what the directory says is wrong, if it does.
	Message string
	msg     string
}

func (e *StatusError) Error() string { return e.msg }

const maxErrorBody = 64 << 10

// newStatusError reads what resp says is wrong.
func newStatusError(doing string, resp *http.Response) *StatusError {
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
	var body struct {
		Message string `json:"message"`
	}
	_ = json.Unmarshal(b, &body) // no message then
	return &StatusError{
		StatusCode: resp.StatusCode,
		Message:    body.Message,
		msg:        fmt.Sprintf("%s: status %d, response: %s", doing, resp.StatusCode, b),
	}
}

func DidFromOp(op *Operation) (string, error) {
	b, err := op.MarshalCBOR()
	if err != nil {
		return "", err
	}
	s := sha256.Sum256(b)
	b32 := strings.ToLower(base32.StdEncoding.EncodeToString(s[:]))
	return "did:plc:" + b32[0:24], nil
}

// RotationKeyDID is the did:key of this PDS's PLC rotation key.
func (c *Client) RotationKeyDID() (string, error) {
	pub := c.rotationKey.PublicKey()
	return pub.DIDKey(), nil
}

// PdsEndpoint is the atproto_pds endpoint of accounts on this PDS.
func (c *Client) PdsEndpoint() string { return "https://" + c.pdsHostname }
