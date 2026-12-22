package identity

import (
	"bytes"
	"encoding/json"
	"slices"
	"unsafe"
)

type DidDoc struct {
	Context             []string                   `json:"@context"`
	Id                  string                     `json:"id"`
	AlsoKnownAs         []string                   `json:"alsoKnownAs"`
	VerificationMethods []DidDocVerificationMethod `json:"verificationMethod"`
	Service             []DidDocService            `json:"service"`

	raw json.RawMessage // what the document was decoded from, if it was
}

// UnmarshalJSON accepts both standard DID "@context" forms: a single URI string
// or an array of URI strings. Inline JSON-LD context objects are left out of
// Context.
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
	trimmed := bytes.TrimSpace(raw.Context)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		switch trimmed[0] {
		case '"':
			var single string
			if err := json.Unmarshal(trimmed, &single); err != nil {
				return err
			}
			ctx = []string{single}
		case '[':
			var items []json.RawMessage
			if err := json.Unmarshal(trimmed, &items); err != nil {
				return err
			}
			ctx = make([]string, 0, len(items))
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
				case '{', 'n':
				default:
					var s string
					return json.Unmarshal(itemTrimmed, &s)
				}
			}
		default:
			return json.Unmarshal(trimmed, &ctx)
		}
	}

	d.Context = ctx
	d.Id = raw.Id
	d.AlsoKnownAs = raw.AlsoKnownAs
	d.VerificationMethods = raw.VerificationMethods
	d.Service = raw.Service
	d.raw = slices.Clone(data)
	return nil
}

// MarshalJSON writes a document that was decoded as it came, with the fields
// that this type doesn't have. Changes to the others are lost.
func (d DidDoc) MarshalJSON() ([]byte, error) {
	if d.raw != nil {
		return d.raw, nil
	}
	type plainDidDoc DidDoc
	return json.Marshal(plainDidDoc(d))
}

// memory is about how many bytes d takes.
func (d *DidDoc) memory() int {
	size := func(texts ...string) (n int) {
		for _, s := range texts {
			n += (len(s) + 7) &^ 7
		}
		return n
	}
	n := int(unsafe.Sizeof(*d)) + cap(d.raw) + size(d.Id) + size(d.Context...) + size(d.AlsoKnownAs...) +
		(cap(d.Context)+cap(d.AlsoKnownAs))*int(unsafe.Sizeof("")) +
		cap(d.VerificationMethods)*int(unsafe.Sizeof(DidDocVerificationMethod{})) +
		cap(d.Service)*int(unsafe.Sizeof(DidDocService{}))
	for _, m := range d.VerificationMethods {
		n += size(m.Id, m.Type, m.Controller, m.PublicKeyMultibase)
	}
	for _, s := range d.Service {
		n += size(s.Id, s.Type, s.ServiceEndpoint)
	}
	return n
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
}

// UnmarshalJSON leaves ServiceEndpoint empty if it is an object or an array.
// DID Core allows those, and no service of atproto has them.
func (s *DidDocService) UnmarshalJSON(data []byte) error {
	var raw struct {
		Id              string          `json:"id"`
		Type            string          `json:"type"`
		ServiceEndpoint json.RawMessage `json:"serviceEndpoint"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	var endpoint string
	if len(raw.ServiceEndpoint) > 0 && raw.ServiceEndpoint[0] != '{' && raw.ServiceEndpoint[0] != '[' {
		if err := json.Unmarshal(raw.ServiceEndpoint, &endpoint); err != nil {
			return err
		}
	}
	*s = DidDocService{Id: raw.Id, Type: raw.Type, ServiceEndpoint: endpoint}
	return nil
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
