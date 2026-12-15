package identity

import (
	"bytes"
	"encoding/json"
	"slices"
)

type DidDoc struct {
	Context             []string                   `json:"@context"`
	Id                  string                     `json:"id"`
	AlsoKnownAs         []string                   `json:"alsoKnownAs"`
	VerificationMethods []DidDocVerificationMethod `json:"verificationMethod"`
	Service             []DidDocService            `json:"service"`
	rawContext          json.RawMessage
}

// UnmarshalJSON accepts both standard DID "@context" forms: a single URI string
// or an array of URI strings (preserving inline JSON-LD context objects for
// lossless re-serialization).
func (d *DidDoc) UnmarshalJSON(data []byte) error {
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return nil
	}
	var raw struct {
		Context             json.RawMessage            `json:"@context"`
		Id                  string                     `json:"id"`
		AlsoKnownAs         []string                   `json:"alsoKnownAs"`
		VerificationMethods []DidDocVerificationMethod `json:"verificationMethod"`
		Service             []DidDocService            `json:"service"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	var ctx []string
	var rawCtx json.RawMessage
	trimmed := bytes.TrimSpace(raw.Context)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		switch trimmed[0] {
		case '"':
			var single string
			if err := json.Unmarshal(trimmed, &single); err != nil {
				return err
			}
			ctx = []string{single}
			rawCtx = slices.Clone(trimmed)
		case '[':
			var items []json.RawMessage
			if err := json.Unmarshal(trimmed, &items); err != nil {
				return err
			}
			ctx = make([]string, 0, len(items))
			hasNonString := false
			for _, item := range items {
				itemTrimmed := bytes.TrimSpace(item)
				if len(itemTrimmed) == 0 {
					continue
				}
				switch itemTrimmed[0] {
				case '"':
					var s string
					if err := json.Unmarshal(itemTrimmed, &s); err != nil {
						return err
					}
					ctx = append(ctx, s)
				case '{':
					hasNonString = true
				case 'n':
					if !bytes.Equal(itemTrimmed, []byte("null")) {
						var s string
						return json.Unmarshal(itemTrimmed, &s)
					}
					hasNonString = true
				default:
					var s string
					return json.Unmarshal(itemTrimmed, &s)
				}
			}
			if hasNonString {
				rawCtx = slices.Clone(trimmed)
			}
		default:
			return json.Unmarshal(trimmed, &ctx)
		}
	}

	d.Context = ctx
	d.rawContext = rawCtx
	d.Id = raw.Id
	d.AlsoKnownAs = raw.AlsoKnownAs
	d.VerificationMethods = raw.VerificationMethods
	d.Service = raw.Service
	return nil
}

// MarshalJSON preserves string "@context" values and inline JSON-LD context
// objects when re-serializing a decoded DID document.
func (d DidDoc) MarshalJSON() ([]byte, error) {
	if len(d.rawContext) > 0 {
		return json.Marshal(struct {
			Context             json.RawMessage            `json:"@context"`
			Id                  string                     `json:"id"`
			AlsoKnownAs         []string                   `json:"alsoKnownAs"`
			VerificationMethods []DidDocVerificationMethod `json:"verificationMethod"`
			Service             []DidDocService            `json:"service"`
		}{
			Context:             d.rawContext,
			Id:                  d.Id,
			AlsoKnownAs:         d.AlsoKnownAs,
			VerificationMethods: d.VerificationMethods,
			Service:             d.Service,
		})
	}
	type plainDidDoc DidDoc
	return json.Marshal(plainDidDoc(d))
}

type DidDocVerificationMethod struct {
	Id                 string `json:"id"`
	Type               string `json:"type"`
	Controller         string `json:"controller"`
	PublicKeyMultibase string `json:"publicKeyMultibase"`
}

type DidDocService struct {
	Id              string `json:"id"`
	Type            string `json:"type"`
	ServiceEndpoint string `json:"serviceEndpoint"`
	rawEndpoint     json.RawMessage
}

// UnmarshalJSON decodes string service endpoints while preserving object- or
// array-valued serviceEndpoint entries on unrelated DID services (W3C DID Core).
func (s *DidDocService) UnmarshalJSON(data []byte) error {
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return nil
	}
	var raw struct {
		Id              string          `json:"id"`
		Type            string          `json:"type"`
		ServiceEndpoint json.RawMessage `json:"serviceEndpoint"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	var endpoint string
	var rawEndpoint json.RawMessage
	trimmed := bytes.TrimSpace(raw.ServiceEndpoint)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		switch trimmed[0] {
		case '"':
			if err := json.Unmarshal(trimmed, &endpoint); err != nil {
				return err
			}
		case '{', '[':
			// Non-string serviceEndpoint on an unrelated service is valid DID Core;
			// leave ServiceEndpoint empty for ATProto URL checks but keep raw JSON
			// so re-serialization (e.g. describeRepo) does not discard it.
			rawEndpoint = slices.Clone(trimmed)
		default:
			return json.Unmarshal(trimmed, &endpoint)
		}
	}

	s.Id = raw.Id
	s.Type = raw.Type
	s.ServiceEndpoint = endpoint
	s.rawEndpoint = rawEndpoint
	return nil
}

// MarshalJSON preserves structured (object or array) serviceEndpoint values
// when re-serializing a decoded DID service entry.
func (s DidDocService) MarshalJSON() ([]byte, error) {
	if s.ServiceEndpoint == "" && len(s.rawEndpoint) > 0 {
		return json.Marshal(struct {
			Id              string          `json:"id"`
			Type            string          `json:"type"`
			ServiceEndpoint json.RawMessage `json:"serviceEndpoint"`
		}{
			Id:              s.Id,
			Type:            s.Type,
			ServiceEndpoint: s.rawEndpoint,
		})
	}
	type plainDidDocService DidDocService
	return json.Marshal(plainDidDocService(s))
}

type DidData struct {
	Did                 string                      `json:"did"`
	VerificationMethods map[string]string           `json:"verificationMethods"`
	RotationKeys        []string                    `json:"rotationKeys"`
	AlsoKnownAs         []string                    `json:"alsoKnownAs"`
	Services            map[string]OperationService `json:"services"`
}

type OperationService struct {
	Type     string `json:"type"`
	Endpoint string `json:"endpoint"`
}

type DidLog []DidLogEntry

type DidLogEntry struct {
	Sig                 string                      `json:"sig"`
	Prev                *string                     `json:"prev"`
	Type                string                      `json:"type"`
	Services            map[string]OperationService `json:"services"`
	AlsoKnownAs         []string                    `json:"alsoKnownAs"`
	RotationKeys        []string                    `json:"rotationKeys"`
	VerificationMethods map[string]string           `json:"verificationMethods"`
	// Legacy "create" genesis op fields, normalized into the fields above by plc.Client.GetLastOp.
	SigningKey  string `json:"signingKey,omitempty"`
	RecoveryKey string `json:"recoveryKey,omitempty"`
	Handle      string `json:"handle,omitempty"`
	Service     string `json:"service,omitempty"`
}

type DidAuditEntry struct {
	Did       string      `json:"did"`
	Operation DidLogEntry `json:"operation"`
	Cid       string      `json:"cid"`
	Nullified bool        `json:"nullified"`
	CreatedAt string      `json:"createdAt"`
}

type DidAuditLog []DidAuditEntry
