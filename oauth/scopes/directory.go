// Portions copied or ported from indigo (MIT); see third_party/indigo/LICENSE.

package scopes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/untrusted"
	"github.com/jcalabro/atmos"
)

// The lexicon authority directory. This is cocoon's port of the parts of
// indigo's identity.BaseDirectory and CacheDirectory that lexicon resolution
// used: _lexicon DNS TXT resolution, did:plc and did:web document fetches,
// and indigo's document parsing (identity.ParseAtprotoIdentity). Which
// authorities resolve, and to which key and PDS, is unchanged;
// directory_parity_test.go checks it against indigo.
//
// One difference: indigo bi-directionally verified the declared handle of
// every authority it looked up. Only the handle's validity could fail a
// lookup (a reserved TLD, including handle.invalid); a handle that did not resolve,
// or resolved elsewhere, only marked the identity's handle invalid, and
// lexicon resolution never reads the handle. So the TLD rules are applied
// here and the handle is not fetched.

// DefaultPLCURL is the PLC directory used when none is configured.
const DefaultPLCURL = "https://plc.directory"

var (
	ErrDIDNotFound          = errors.New("DID not found")
	ErrDIDResolutionFailed  = errors.New("DID resolution failed")
	ErrNSIDNotFound         = errors.New("NSID not associated with a DID")
	ErrNSIDResolutionFailed = errors.New("NSID resolution mechanism failed")
	ErrHandleReservedTLD    = errors.New("handle top-level domain is disallowed")
)

// directory looks up a lexicon authority's identity.
type directory interface {
	LookupDID(ctx context.Context, did atmos.DID) (*identity.AtprotoIdentity, error)
}

// nsidResolver resolves an NSID's authority domain to a DID through
// `_lexicon.<authority>` DNS TXT records. The zero value uses the system
// resolver.
type nsidResolver struct {
	Resolver net.Resolver
}

func (d *nsidResolver) ResolveNSID(ctx context.Context, nsid atmos.NSID) (atmos.DID, error) {
	res, err := d.Resolver.LookupTXT(ctx, "_lexicon."+nsid.Authority())
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return "", ErrNSIDNotFound
	}
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrNSIDResolutionFailed, err)
	}
	for _, s := range res {
		if raw, ok := strings.CutPrefix(s, "did="); ok {
			did, err := atmos.ParseDID(raw)
			if err != nil {
				return "", fmt.Errorf("%w: invalid DID in DNS record: %w", ErrNSIDResolutionFailed, err)
			}
			return did, nil
		}
	}
	return "", ErrNSIDNotFound
}

// baseDirectory fetches and parses DID documents.
type baseDirectory struct {
	// PLCURL has a scheme, host and optional port; no path or trailing slash.
	PLCURL     string
	HTTPClient http.Client
	UserAgent  string
}

// didDocument is the subset of a DID document lexicon resolution reads. As
// with indigo's DIDDocument, a field of the wrong JSON type (an object-valued
// serviceEndpoint, say) fails the whole document.
type didDocument struct {
	DID                *string  `json:"id"`
	AlsoKnownAs        []string `json:"alsoKnownAs,omitempty"`
	VerificationMethod []struct {
		ID                 string `json:"id"`
		Type               string `json:"type"`
		Controller         string `json:"controller"`
		PublicKeyMultibase string `json:"publicKeyMultibase"`
	} `json:"verificationMethod,omitempty"`
	Service []struct {
		ID              string `json:"id"`
		Type            string `json:"type"`
		ServiceEndpoint string `json:"serviceEndpoint"`
	} `json:"service,omitempty"`
}

func (d *baseDirectory) LookupDID(ctx context.Context, did atmos.DID) (*identity.AtprotoIdentity, error) {
	b, err := d.resolveDIDBytes(ctx, did)
	if err != nil {
		return nil, err
	}
	var ident *identity.AtprotoIdentity
	err = untrusted.Decode(ctx, len(b), func() error { ident, err = parseDocument(did, b); return err })
	return ident, err
}

func parseDocument(did atmos.DID, b []byte) (*identity.AtprotoIdentity, error) {
	var doc didDocument
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("%w: JSON DID document parse: %w", ErrDIDResolutionFailed, err)
	}
	// indigo decoded the id as a syntax.DID: a string that is not a DID
	// failed the parse, while null left it empty.
	if doc.DID != nil {
		if _, err := atmos.ParseDID(*doc.DID); err != nil {
			return nil, fmt.Errorf("%w: JSON DID document parse: %w", ErrDIDResolutionFailed, err)
		}
	}
	if doc.DID == nil || *doc.DID != did.String() {
		return nil, fmt.Errorf("document ID did not match DID")
	}
	methods := make([]identity.DidDocVerificationMethod, len(doc.VerificationMethod))
	for i, vm := range doc.VerificationMethod {
		methods[i] = identity.DidDocVerificationMethod{Id: vm.ID, Type: vm.Type, Controller: vm.Controller, PublicKeyMultibase: vm.PublicKeyMultibase}
	}
	services := make([]identity.DidDocService, len(doc.Service))
	for i, s := range doc.Service {
		services[i] = identity.DidDocService{Id: s.ID, Type: s.Type, ServiceEndpoint: s.ServiceEndpoint}
	}
	ident := identity.ParseAtprotoIdentity(did.String(), doc.AlsoKnownAs, methods, services)
	// handle.invalid falls under the reserved .invalid TLD.
	if handle, err := ident.DeclaredHandle(); err == nil && !allowedTLD(handle) {
		return nil, ErrHandleReservedTLD
	}
	return &ident, nil
}

func allowedTLD(handle string) bool {
	switch handle[strings.LastIndexByte(handle, '.')+1:] {
	case "local", "arpa", "invalid", "localhost", "internal", "example", "onion", "alt":
		return false
	}
	return true
}

func (d *baseDirectory) resolveDIDBytes(ctx context.Context, did atmos.DID) ([]byte, error) {
	var u string
	switch did.Method() {
	case "web":
		hostname := did.Identifier()
		h, err := atmos.ParseHandle(hostname)
		if err != nil {
			return nil, fmt.Errorf("did:web identifier not a simple hostname: %s", hostname)
		}
		if !allowedTLD(h.Normalize().String()) {
			return nil, fmt.Errorf("did:web hostname has disallowed TLD: %s", hostname)
		}
		u = "https://" + hostname + "/.well-known/did.json"
	case "plc":
		plcURL := d.PLCURL
		if plcURL == "" {
			plcURL = DefaultPLCURL
		}
		u = plcURL + "/" + did.String()
	default:
		return nil, fmt.Errorf("DID method not supported: %s", did.Method())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("constructing HTTP request for DID resolution: %w", err)
	}
	if d.UserAgent != "" {
		req.Header.Set("User-Agent", d.UserAgent)
	}
	resp, err := d.HTTPClient.Do(req)
	if did.Method() == "web" {
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, fmt.Errorf("%w: DNS NXDOMAIN", ErrDIDNotFound)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("%w: DID document fetch: %w", ErrDIDResolutionFailed, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, fmt.Errorf("%w: HTTP status 404", ErrDIDNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, fmt.Errorf("%w: HTTP status %d", ErrDIDResolutionFailed, resp.StatusCode)
	}
	b, err := untrusted.Read(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("%w: DID document fetch: %w", ErrDIDResolutionFailed, err)
	}
	return b, nil
}

// cacheDirectory caches lookups: successes for hitTTL, failures for errTTL.
type cacheDirectory struct {
	Inner  directory
	hitTTL time.Duration
	errTTL time.Duration
	cache  *lookupCache
}

func newCacheDirectory(inner directory, hitTTL, errTTL time.Duration) *cacheDirectory {
	return &cacheDirectory{Inner: inner, hitTTL: hitTTL, errTTL: errTTL, cache: newLookupCache()}
}

func (d *cacheDirectory) LookupDID(ctx context.Context, did atmos.DID) (*identity.AtprotoIdentity, error) {
	return lookup(ctx, d.cache, did.String(), d.hitTTL, d.errTTL, func(ctx context.Context) (*identity.AtprotoIdentity, error) {
		return d.Inner.LookupDID(ctx, did)
	})
}
