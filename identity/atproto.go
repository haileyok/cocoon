// Portions copied or ported from indigo (MIT); see third_party/indigo/LICENSE.

package identity

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	"github.com/jcalabro/atmos"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/mr-tron/base58"
	secp256k1secec "gitlab.com/yawning/secp256k1-voi/secec"
)

// The atproto view of a DID document: the declared keys and services, keyed by
// ID fragment. This keeps the rules cocoon used through indigo's
// identity.ParseIdentity, which differ from atmos's IdentityFromDocument:
//
//   - a method's ID is split at its first '#', and anything before the '#'
//     is ignored ("#atproto", "<did>#atproto" and "x#atproto" all declare
//     "atproto");
//   - a verification method counts only when its controller is exactly the
//     DID string, and the first such method for a fragment wins (methods
//     with another controller do not reserve the fragment);
//   - the first service for a fragment wins, whatever its type;
//   - Multikey plus the legacy EcdsaSecp256r1VerificationKey2019 and
//     EcdsaSecp256k1VerificationKey2019 key types are accepted.
//
// compat/atmoscompat/identity_test.go checks these against indigo.

// ErrKeyNotDeclared means the document declares no key for the fragment.
var ErrKeyNotDeclared = errors.New("DID document did not declare a relevant public key")

// ErrHandleNotDeclared means the document has no parseable at:// handle.
var ErrHandleNotDeclared = errors.New("DID document did not declare a handle")

// AtprotoIdentity is the parsed atproto subset of a DID document.
type AtprotoIdentity struct {
	DID         string
	AlsoKnownAs []string
	Services    map[string]ServiceEndpoint
	Keys        map[string]VerificationMethod
}

// VerificationMethod is a declared key: its type and multibase text.
type VerificationMethod struct {
	Type               string
	PublicKeyMultibase string
}

// ServiceEndpoint is a declared service: its type and endpoint URL.
type ServiceEndpoint struct {
	Type string
	URL  string
}

// ParseAtprotoIdentity indexes a DID document's keys and services by
// fragment. It never fails; missing or unusable entries surface when they
// are looked up.
func ParseAtprotoIdentity(did string, alsoKnownAs []string, methods []DidDocVerificationMethod, services []DidDocService) AtprotoIdentity {
	keys := make(map[string]VerificationMethod, len(methods))
	for _, vm := range methods {
		_, frag, ok := strings.Cut(vm.Id, "#")
		if !ok {
			continue
		}
		// Ignore keys not controlled by this DID itself.
		if vm.Controller != did {
			continue
		}
		if _, ok := keys[frag]; ok {
			continue
		}
		keys[frag] = VerificationMethod{Type: vm.Type, PublicKeyMultibase: vm.PublicKeyMultibase}
	}
	svcs := make(map[string]ServiceEndpoint, len(services))
	for _, s := range services {
		_, frag, ok := strings.Cut(s.Id, "#")
		if !ok {
			continue
		}
		if _, ok := svcs[frag]; ok {
			continue
		}
		svcs[frag] = ServiceEndpoint{Type: s.Type, URL: s.ServiceEndpoint}
	}
	return AtprotoIdentity{DID: did, AlsoKnownAs: alsoKnownAs, Services: svcs, Keys: keys}
}

// AtprotoSigningKey returns the #atproto signing key a DID document declares
// for did.
func AtprotoSigningKey(did string, methods []DidDocVerificationMethod) (atcrypto.PublicKey, error) {
	ident := ParseAtprotoIdentity(did, nil, methods, nil)
	return ident.PublicKey()
}

// PublicKey returns the #atproto signing key.
func (i *AtprotoIdentity) PublicKey() (atcrypto.PublicKey, error) {
	return i.GetPublicKey("atproto")
}

// GetPublicKey parses the key declared under fragment id.
func (i *AtprotoIdentity) GetPublicKey(id string) (atcrypto.PublicKey, error) {
	k, ok := i.Keys[id]
	if !ok {
		return nil, ErrKeyNotDeclared
	}
	return k.PublicKey()
}

// maxMultibaseKeyLen is well over the 90 characters of an uncompressed P-256 or
// secp256k1 key, the longest there is.
const maxMultibaseKeyLen = 128

// PublicKey parses a declared key by its type. Decoding base58 takes time that
// grows with the square of the length, and anyone can serve a did:web document
// with a key of megabytes, so a key that cannot be valid is not decoded.
func (k VerificationMethod) PublicKey() (atcrypto.PublicKey, error) {
	if len(k.PublicKeyMultibase) > maxMultibaseKeyLen {
		return nil, fmt.Errorf("identity key is too long: %d characters", len(k.PublicKeyMultibase))
	}
	switch k.Type {
	case "Multikey":
		return atcrypto.ParsePublicMultibase(k.PublicKeyMultibase)
	case "EcdsaSecp256r1VerificationKey2019":
		raw, err := legacyMultibaseBytes(k.PublicKeyMultibase)
		if err != nil {
			return nil, err
		}
		// Uncompressed SEC1 only, as elliptic.Unmarshal took it.
		return atcrypto.ParsePublicUncompressedP256(raw)
	case "EcdsaSecp256k1VerificationKey2019":
		raw, err := legacyMultibaseBytes(k.PublicKeyMultibase)
		if err != nil {
			return nil, err
		}
		// Any SEC1 encoding (compressed or uncompressed) except the identity
		// point: the same decoder indigo used.
		pub, err := secp256k1secec.NewPublicKey(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid K-256/secp256k1 public key: %w", err)
		}
		return atcrypto.ParsePublicBytesK256(pub.Point().CompressedBytes())
	default:
		return nil, fmt.Errorf("unsupported atproto public key type: %s", k.Type)
	}
}

func legacyMultibaseBytes(s string) ([]byte, error) {
	if len(s) < 2 || s[0] != 'z' {
		return nil, fmt.Errorf("identity key not a multibase base58btc string")
	}
	raw, err := base58.Decode(s[1:])
	if err != nil {
		return nil, fmt.Errorf("identity key multibase parsing: %w", err)
	}
	return raw, nil
}

// PDSEndpoint returns the #atproto_pds service URL, or "" when it is absent
// or does not parse as a URL.
func (i *AtprotoIdentity) PDSEndpoint() string {
	return i.GetServiceEndpoint("atproto_pds")
}

// GetServiceEndpoint returns the URL of the service under fragment id.
func (i *AtprotoIdentity) GetServiceEndpoint(id string) string {
	endpoint, ok := i.Services[id]
	if !ok {
		return ""
	}
	if _, err := url.Parse(endpoint.URL); err != nil {
		return ""
	}
	return endpoint.URL
}

// DeclaredHandle returns the first syntactically valid at:// handle in
// alsoKnownAs, normalized.
func (i *AtprotoIdentity) DeclaredHandle() (string, error) {
	for _, u := range i.AlsoKnownAs {
		if strings.HasPrefix(u, "at://") && len(u) > len("at://") {
			h, err := atmos.ParseHandle(u[5:])
			if err != nil {
				continue
			}
			return h.Normalize().String(), nil
		}
	}
	return "", ErrHandleNotDeclared
}
