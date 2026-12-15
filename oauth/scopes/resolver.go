package scopes

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/bluesky-social/gttp"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/lexschema"
	"github.com/haileyok/cocoon/internal/outbound"
	"github.com/jcalabro/atmos"
)

// PermissionSetResolver resolves an `include:<nsid>` scope to its permission-set
// lexicon. ResolvePermissionSet returns the parsed permission-set when the NSID
// resolves to a valid permission-set record, or an error otherwise.
type PermissionSetResolver interface {
	ResolvePermissionSet(ctx context.Context, nsid string) (*lexschema.SchemaPermissionSet, error)
}

// LocalLexiconReader reads committed CBOR from a trusted local actor store.
// hosted=false, err=nil is the only result that permits remote resolution.
// Missing/unavailable local records and database failures must return errors.
type LocalLexiconReader func(context.Context, atmos.DID, atmos.NSID) (record []byte, hosted bool, err error)

type cacheEntry struct {
	ps      *lexschema.SchemaPermissionSet
	err     error
	expires time.Time
}

// LexiconResolver resolves permission sets through lexicon resolution (DNS
// TXT `_lexicon.<authority>` -> DID -> `com.atproto.lexicon.schema` record),
// with a small in-memory TTL cache for both positive and negative results.
type LexiconResolver struct {
	dir         directory
	dns         nsidResolver
	httpClient  *http.Client
	localReader LocalLexiconReader

	posTTL time.Duration
	negTTL time.Duration

	mu         sync.Mutex
	cache      map[string]cacheEntry
	spaceCache map[string]spaceCacheEntry
}

// SetLocalLexiconReader installs the local actor-store hook during startup,
// before the resolver is first used. DNS still determines the NSID authority.
func (r *LexiconResolver) SetLocalLexiconReader(reader LocalLexiconReader) {
	r.localReader = reader
}

// NewLexiconResolver builds a resolver with guarded identity and record fetching.
func NewLexiconResolver() *LexiconResolver {
	return NewLexiconResolverWithPLCURL("")
}

// NewLexiconResolverWithPLCURL builds a resolver whose authority directory
// resolves did:plc identities against plcURL. An empty plcURL uses
// DefaultPLCURL. An explicitly configured directory is trusted for direct
// DID-document fetches only.
func NewLexiconResolverWithPLCURL(plcURL string) *LexiconResolver {
	base := &baseDirectory{
		PLCURL:     DefaultPLCURL,
		HTTPClient: *newLexiconHTTPClient(plcURL, gttp.WithNoRedirects()),
		UserAgent:  "cocoon",
	}
	if plcURL != "" {
		base.PLCURL = strings.TrimRight(plcURL, "/")
	}
	// indigo's default cache sizes. Its 24-hour hit lifetime applied only to
	// identities whose handle verified; this directory does not verify
	// handles, so every hit gets indigo's 5-minute unverified lifetime.
	return NewLexiconResolverWithDirectory(newCacheDirectory(base, 250_000, 5*time.Minute, 2*time.Minute))
}

// NewLexiconResolverWithDirectory uses a caller-controlled identity directory.
// Record fetching remains guarded even when the directory is supplied.
func NewLexiconResolverWithDirectory(dir directory) *LexiconResolver {
	return &LexiconResolver{
		dir:        dir,
		httpClient: newLexiconHTTPClient(""),
		posTTL:     time.Hour,
		negTTL:     time.Minute,
		cache:      map[string]cacheEntry{},
	}
}

func newLexiconHTTPClient(plcURL string, opts ...gttp.Option) *http.Client {
	client := gttp.New(append(opts,
		gttp.WithStrictSSRFProtection(), gttp.WithNoProxy(), gttp.WithNoRetries(),
		gttp.WithTimeout(10*time.Second),
		gttp.WithMaxResponseBodyBytes(helpers.SafeFetchClientMaxBodyBytes),
	)...)
	transport := &lexiconTransport{public: client.Transport, plcURL: strings.TrimRight(plcURL, "/")}
	if plcURL != "" {
		// Only the operator-configured PLC directory may use a private endpoint.
		// Its redirects must never inherit this exception.
		transport.plc = gttp.New(gttp.WithNoRedirects(), gttp.WithNoProxy(), gttp.WithNoRetries(),
			gttp.WithTimeout(10*time.Second), gttp.WithMaxResponseBodyBytes(helpers.SafeFetchClientMaxBodyBytes))
	}
	// Only the configured PLC directory is a trusted host label: other
	// lexicon and DID hosts come from DNS records and DID documents.
	trusted := plcURL
	if trusted == "" {
		trusted = DefaultPLCURL
	}
	client.Transport = outbound.NewTransport(transport, outbound.ServiceLexicon, outbound.TrustHosts(trusted))
	return client
}

type lexiconTransport struct {
	public http.RoundTripper
	plcURL string
	plc    *http.Client
}

func (t *lexiconTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.plc != nil {
		if suffix, ok := strings.CutPrefix(req.URL.String(), t.plcURL+"/"); ok && !strings.Contains(suffix, "%") {
			if did, err := atmos.ParseDID(suffix); err == nil && did.Method() == "plc" {
				return t.plc.Do(req)
			}
		}
	}
	// Enforce the reference's public fetch URL policy on every actual request,
	// including redirects. gttp separately binds IP checks to DNS resolution/dial.
	// ParseAddr also recognizes zoned IPv6 literals, unlike net.ParseIP.
	_, ipErr := netip.ParseAddr(req.URL.Hostname())
	if req.URL.Scheme != "https" || (req.URL.Port() != "" && req.URL.Port() != "443") || ipErr == nil {
		return nil, fmt.Errorf("lexicon fetch requires HTTPS on port 443 with a DNS hostname")
	}
	return t.public.RoundTrip(req)
}

func (r *LexiconResolver) ResolvePermissionSet(ctx context.Context, nsidStr string) (*lexschema.SchemaPermissionSet, error) {
	if cached, ok := r.lookup(nsidStr); ok {
		return cached.ps, cached.err
	}

	ps, err := r.resolve(ctx, nsidStr)
	r.store(nsidStr, ps, err)
	return ps, err
}

func (r *LexiconResolver) resolve(ctx context.Context, nsidStr string) (*lexschema.SchemaPermissionSet, error) {
	nsid, err := atmos.ParseNSID(nsidStr)
	if err != nil {
		return nil, fmt.Errorf("invalid nsid %q: %w", nsidStr, err)
	}

	record, err := r.fetchLexicon(ctx, nsid)
	if err != nil {
		return nil, fmt.Errorf("could not resolve permission set %q: %w", nsidStr, err)
	}
	var sf lexschema.SchemaFile
	if err := json.Unmarshal(record, &sf); err != nil {
		return nil, fmt.Errorf("invalid lexicon %q: %w", nsidStr, err)
	}

	main, ok := sf.Defs["main"]
	if !ok {
		return nil, fmt.Errorf("lexicon %q has no main definition", nsidStr)
	}
	ps, ok := main.Inner.(lexschema.SchemaPermissionSet)
	if !ok {
		return nil, fmt.Errorf("lexicon %q main definition is not a permission-set", nsidStr)
	}
	return &ps, nil
}

// fetchLexicon keeps the HTTP client under the resolver's control.
func (r *LexiconResolver) fetchLexicon(ctx context.Context, nsid atmos.NSID) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	did, err := r.dns.ResolveNSID(ctx, nsid)
	if err != nil {
		return nil, err
	}
	if r.localReader != nil {
		record, hosted, err := r.localReader(ctx, did, nsid)
		if err != nil {
			return nil, fmt.Errorf("local lexicon: %w", err)
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if hosted {
			return parseLexiconRecord(record, nsid)
		}
	}
	ident, err := r.dir.LookupDID(ctx, did)
	if err != nil {
		return nil, err
	}
	if ident == nil || ident.DID != did.String() {
		return nil, fmt.Errorf("lexicon authority identity does not match %s", did)
	}
	req, err := lexiconRecordRequest(ctx, ident.PDSEndpoint(), did.String(), nsid.String())
	if err != nil {
		return nil, err
	}
	hc := r.httpClient
	if hc == nil {
		hc = http.DefaultClient // atclient's fallback
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	// Read the guarded body before decoding: json.Decoder can accept a complete
	// value while ignoring a size-limit error returned with its final bytes.
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading lexicon response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var failure struct {
			Name    string `json:"error"`
			Message string `json:"message,omitempty"`
		}
		if err := json.Unmarshal(body, &failure); err != nil {
			return nil, &APIError{StatusCode: resp.StatusCode}
		}
		return nil, &APIError{StatusCode: resp.StatusCode, Name: failure.Name, Message: failure.Message}
	}
	record, err := verifyLexiconProof(ctx, body, ident, nsid)
	if err != nil {
		return nil, fmt.Errorf("invalid lexicon proof: %w", err)
	}
	return record, nil
}

func (r *LexiconResolver) lookup(nsid string) (cacheEntry, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry, ok := r.cache[nsid]
	if !ok || time.Now().After(entry.expires) {
		return cacheEntry{}, false
	}
	return entry, true
}

func (r *LexiconResolver) store(nsid string, ps *lexschema.SchemaPermissionSet, err error) {
	ttl := r.posTTL
	if err != nil {
		ttl = r.negTTL
	}
	r.mu.Lock()
	r.cache[nsid] = cacheEntry{ps: ps, err: err, expires: time.Now().Add(ttl)}
	r.mu.Unlock()
}

// lexiconRecordRequest builds the com.atproto.sync.getRecord request for a
// lexicon schema record, the way indigo's atclient built it: the PDS
// endpoint's scheme and host with the XRPC path, any path or query on the
// endpoint replaced.
func lexiconRecordRequest(ctx context.Context, endpoint, did, nsid string) (*http.Request, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, err
	}
	if u.Host == "" {
		return nil, fmt.Errorf("empty hostname in host URL")
	}
	if u.Scheme == "" {
		return nil, fmt.Errorf("empty scheme in host URL")
	}
	u.Path = "/xrpc/com.atproto.sync.getRecord"
	u.RawQuery = url.Values{
		"collection": {"com.atproto.lexicon.schema"},
		"did":        {did},
		"rkey":       {nsid},
	}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "indigo-sdk")
	return req, nil
}

// APIError is a non-2xx XRPC response from a lexicon authority's PDS. Its
// message matches indigo's atclient.APIError.
type APIError struct {
	StatusCode int
	Name       string
	Message    string
}

func (ae *APIError) Error() string {
	if ae.StatusCode > 0 {
		if ae.Name != "" && ae.Message != "" {
			return fmt.Sprintf("API request failed (HTTP %d): %s: %s", ae.StatusCode, ae.Name, ae.Message)
		} else if ae.Name != "" {
			return fmt.Sprintf("API request failed (HTTP %d): %s", ae.StatusCode, ae.Name)
		}
		return fmt.Sprintf("API request failed (HTTP %d)", ae.StatusCode)
	}
	return "API request failed"
}
