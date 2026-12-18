package identity

import (
	"context"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/bluesky-social/gttp"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/outbound"
	"github.com/haileyok/cocoon/internal/untrusted"
	"github.com/jcalabro/atmos"
)

type BackingCache interface {
	GetDoc(did string) (*DidDoc, bool)
	PutDoc(did string, doc *DidDoc) error
	BustDoc(did string) error

	GetDid(handle string) (string, bool)
	PutDid(handle string, did string) error
	BustDid(handle string) error
}

type Passport struct {
	h         *http.Client
	plcHTTP   *http.Client
	lookupTXT txtLookupFunc
	bc        BackingCache
	plcURL    string
	mu        sync.RWMutex
}

// PassportOption configures optional Passport behavior.
type PassportOption func(*Passport)

// WithPlcURL sets the PLC directory used to resolve did:plc documents.
// An empty value keeps DefaultPlcURL.
func WithPlcURL(plcURL string) PassportOption {
	return func(p *Passport) {
		if plcURL != "" {
			p.plcURL = plcURL
		}
	}
}

// WithTXTLookup overrides the DNS TXT lookup used for handle resolution.
func WithTXTLookup(fn func(ctx context.Context, name string) ([]string, error)) PassportOption {
	return func(p *Passport) {
		if fn != nil {
			p.lookupTXT = fn
		}
	}
}

// NewPassport uses restricted web fetching and a separate client for the
// configured PLC directory. An explicit client overrides both defaults.
//
// The default clients are counted in cocoon's outbound metrics: the PLC
// client as "plc", with the configured directory as a trusted host, and the
// web client as "identity", whose did:web and handle hosts are anyone's
// choice and so always labeled "other".
func NewPassport(h *http.Client, bc BackingCache, opts ...PassportOption) *Passport {
	p := &Passport{
		h:         h,
		plcHTTP:   h,
		lookupTXT: net.DefaultResolver.LookupTXT,
		bc:        bc,
		plcURL:    DefaultPlcURL,
	}
	for _, opt := range opts {
		opt(p)
	}

	if h == nil {
		p.h = outbound.WrapClient(helpers.NewSafeFetchClient(), outbound.ServiceIdentity)
		p.plcHTTP = outbound.WrapClient(gttp.New(
			gttp.WithNoRedirects(),
			gttp.WithNoProxy(),
			gttp.WithMaxResponseBodyBytes(helpers.SafeFetchClientMaxBodyBytes),
			gttp.WithTimeout(10*time.Second),
			gttp.WithNoRetries(),
		), outbound.ServicePLC, outbound.TrustHosts(p.plcURL))
	}

	return p
}

// FetchDocLive fetches a DID document directly without reading or writing the cache.
func (p *Passport) FetchDocLive(ctx context.Context, did string) (*DidDoc, error) {
	h := p.h
	if strings.HasPrefix(did, "did:plc:") {
		h = p.plcHTTP
	}
	return FetchDidDoc(ctx, h, p.plcURL, did)
}

// FetchDoc returns the DID document for did, from the cache when it holds
// one. Only a document whose id is exactly did is returned or cached.
func (p *Passport) FetchDoc(ctx context.Context, did string) (*DidDoc, error) {
	skipCache, _ := ctx.Value("skip-cache").(bool)

	if !skipCache {
		p.mu.RLock()
		cached, ok := p.bc.GetDoc(did)
		p.mu.RUnlock()

		// FetchDocLive never yields a document for another DID, but a
		// BackingCache may hold entries written some other way; one whose
		// id doesn't match is a miss.
		if ok && cached != nil && cached.Id == did {
			return cached, nil
		}
	}

	if err := untrusted.MayFetch(ctx); err != nil {
		return nil, err
	}
	doc, err := p.FetchDocLive(ctx, did)
	if err != nil {
		return nil, err
	}

	p.mu.Lock()
	p.bc.PutDoc(did, doc)
	p.mu.Unlock()

	return doc, nil
}

func (p *Passport) ResolveHandle(ctx context.Context, handle string) (string, error) {
	normalized, err := normalizeResolvableHandle(handle)
	if err != nil {
		return "", err
	}
	handle = normalized

	skipCache, _ := ctx.Value("skip-cache").(bool)

	if !skipCache {
		p.mu.RLock()
		cached, ok := p.bc.GetDid(handle)
		p.mu.RUnlock()

		if ok {
			return cached, nil
		}
	}

	did, err := resolveHandle(ctx, p.h, p.lookupTXT, handle)
	if err != nil {
		return "", err
	}

	p.mu.Lock()
	p.bc.PutDid(handle, did)
	p.mu.Unlock()

	return did, nil
}

func (p *Passport) BustDoc(ctx context.Context, did string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.bc.BustDoc(did)
}

func (p *Passport) BustDid(ctx context.Context, handle string) error {
	if parsed, err := atmos.ParseHandle(handle); err == nil {
		handle = parsed.Normalize().String()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.bc.BustDid(handle)
}
