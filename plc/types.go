package plc

import (
	"encoding/json"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/lexdata"
	"github.com/jcalabro/atmos/cbor"
)

type DidCredentials struct {
	VerificationMethods map[string]string                    `json:"verificationMethods"`
	RotationKeys        []string                             `json:"rotationKeys,omitempty"`
	AlsoKnownAs         []string                             `json:"alsoKnownAs,omitempty"`
	Services            map[string]identity.OperationService `json:"services"`
}

type Operation struct {
	Type                string                               `json:"type"`
	VerificationMethods map[string]string                    `json:"verificationMethods"`
	RotationKeys        []string                             `json:"rotationKeys"`
	AlsoKnownAs         []string                             `json:"alsoKnownAs"`
	Services            map[string]identity.OperationService `json:"services"`
	Prev                *string                              `json:"prev"`
	Sig                 string                               `json:"sig,omitempty"`
}

type OperationService struct {
	Type     string `json:"type"`
	Endpoint string `json:"endpoint"`
}

func (po *Operation) MarshalCBOR() ([]byte, error) {
	if po == nil {
		// DAG-CBOR null, the bytes cbor-gen's CborNull held.
		return []byte{0xf6}, nil
	}

	b, err := json.Marshal(po)
	if err != nil {
		return nil, err
	}

	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}

	b, err = lexdata.EncodeCBOR(m)
	if err != nil {
		return nil, err
	}

	return b, nil
}

// CID is the operation's CID in the DID's log, which covers its signature.
func (po *Operation) CID() (string, error) {
	b, err := po.MarshalCBOR()
	if err != nil {
		return "", err
	}
	return cbor.ComputeCID(cbor.CodecDagCBOR, b).String(), nil
}
