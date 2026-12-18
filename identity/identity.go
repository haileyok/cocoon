package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/bluesky-social/gttp"
	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/haileyok/cocoon/internal/untrusted"
	"github.com/jcalabro/atmos"
)

// Handle resolution errors distinguish two outcomes so callers can tell
// whether nothing claims a handle (4xx) or a lookup could not be completed
// and should stay retryable (5xx).
var (
	// ErrHandleNotFound means resolution answered definitively without a valid
	// DID (for example NXDOMAIN, no valid did= TXT record, HTTP 404/410/403, a
	// non-DID web page, or a disallowed TLD).
	ErrHandleNotFound = errors.New("handle not found")

	// ErrHandleResolutionFailed means at least one resolution method could not
	// be completed (DNS failure or timeout, connection/TLS error, cancellation,
	// or an unexpected HTTP status), so whether the handle resolves is unknown.
	ErrHandleResolutionFailed = errors.New("handle resolution failed")
)

// maxWellKnownHandleBodyBytes caps /.well-known/atproto-did reads so callers
// passing a custom HTTP client cannot be forced to buffer arbitrarily large
// web pages. Any valid ATProto DID fits well within 4 KiB.
const maxWellKnownHandleBodyBytes = 4096

// hasTimeoutError reports whether err wraps a timeout net.Error, unwrapping
// *url.Error first so its own non-recursive Timeout() method does not shadow a
// timeout buried inside a multi-error wrapper like gttp's.
func hasTimeoutError(err error) bool {
	for err != nil {
		var urlErr *url.Error
		if !errors.As(err, &urlErr) {
			break
		}
		if urlErr.Timeout() {
			return true
		}
		err = urlErr.Err
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// IsPermanentClientHTTPStatus reports whether status is a definitive 4xx
// client/misconfiguration response, excluding retryable 4xx statuses
// (408 Request Timeout, 421 Misdirected Request, 425 Too Early, 429 Too Many
// Requests).
func IsPermanentClientHTTPStatus(status int) bool {
	return status >= http.StatusBadRequest && status < http.StatusInternalServerError &&
		status != http.StatusRequestTimeout &&
		status != http.StatusMisdirectedRequest &&
		status != http.StatusTooEarly &&
		status != http.StatusTooManyRequests
}

// IsPermanentFetchPolicyError reports whether err is a definitive safe-fetch
// policy rejection (blocked IP range, DNS NXDOMAIN, oversized response,
// decompression bomb, redirect loop, too many redirects, or scheme downgrade)
// rather than a transient network, DNS, timeout, or cancellation failure.
func IsPermanentFetchPolicyError(err error) bool {
	if errors.Is(err, gttp.ErrBlockedByIPPolicy) {
		// gttp wraps all DNS lookup errors in ErrBlockedByIPPolicy. Keep
		// cancellations, timeouts, and non-NXDOMAIN DNS failures transient so
		// temporary resolver outages stay retryable.
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return false
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) {
			return dnsErr.IsNotFound
		}
		if hasTimeoutError(err) {
			return false
		}
		return true
	}
	return errors.Is(err, gttp.ErrResponseTooLarge) ||
		errors.Is(err, gttp.ErrDecompressionBomb) ||
		errors.Is(err, gttp.ErrRedirectLoop) ||
		errors.Is(err, gttp.ErrTooManyRedirects) ||
		errors.Is(err, gttp.ErrSchemeDowngrade)
}

type txtLookupFunc func(ctx context.Context, name string) ([]string, error)

func parseHandleTXTRecords(recs []string) (string, error) {
	var found string
	for _, rec := range recs {
		did, ok := strings.CutPrefix(rec, "did=")
		if !ok {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("%w: handle could not be resolved via txt: multiple did records found", ErrHandleNotFound)
		}
		if _, err := atmos.ParseDID(did); err != nil {
			return "", fmt.Errorf("%w: handle could not be resolved via txt: invalid did in record", ErrHandleNotFound)
		}
		found = did
	}
	if found == "" {
		return "", fmt.Errorf("%w: handle could not be resolved via txt: no record found", ErrHandleNotFound)
	}
	return found, nil
}

func resolveHandleFromTXT(ctx context.Context, lookupTXT txtLookupFunc, handle string) (string, error) {
	if lookupTXT == nil {
		lookupTXT = net.DefaultResolver.LookupTXT
	}
	name := fmt.Sprintf("_atproto.%s.", handle)
	recs, err := lookupTXT(ctx, name)
	if err != nil {
		if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				return "", fmt.Errorf("%w: handle could not be resolved via txt: %w", ErrHandleNotFound, err)
			}
		}
		return "", fmt.Errorf("%w: handle could not be resolved via txt: %w", ErrHandleResolutionFailed, err)
	}
	return parseHandleTXTRecords(recs)
}

func ResolveHandleFromTXT(ctx context.Context, handle string) (string, error) {
	return resolveHandleFromTXT(ctx, net.DefaultResolver.LookupTXT, handle)
}

func ResolveHandleFromWellKnown(ctx context.Context, cli *http.Client, handle string) (string, error) {
	ustr := fmt.Sprintf("https://%s/.well-known/atproto-did", handle)
	req, err := http.NewRequestWithContext(
		ctx,
		"GET",
		ustr,
		nil,
	)
	if err != nil {
		return "", fmt.Errorf("%w: handle could not be resolved via web: %w", ErrHandleResolutionFailed, err)
	}

	resp, err := cli.Do(req)
	if err != nil {
		if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			if IsPermanentFetchPolicyError(err) {
				return "", fmt.Errorf("%w: handle could not be resolved via web: %w", ErrHandleNotFound, err)
			}
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				return "", fmt.Errorf("%w: handle could not be resolved via web: %w", ErrHandleNotFound, err)
			}
		}
		return "", fmt.Errorf("%w: handle could not be resolved via web: %w", ErrHandleResolutionFailed, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		if IsPermanentClientHTTPStatus(resp.StatusCode) {
			return "", fmt.Errorf("%w: handle could not be resolved via web: invalid status code %d", ErrHandleNotFound, resp.StatusCode)
		}
		return "", fmt.Errorf("%w: handle could not be resolved via web: invalid status code %d", ErrHandleResolutionFailed, resp.StatusCode)
	}

	b, err := io.ReadAll(io.LimitReader(resp.Body, maxWellKnownHandleBodyBytes+1))
	if err != nil {
		if IsPermanentFetchPolicyError(err) {
			return "", fmt.Errorf("%w: handle could not be resolved via web: %w", ErrHandleNotFound, err)
		}
		return "", fmt.Errorf("%w: handle could not be resolved via web: %w", ErrHandleResolutionFailed, err)
	}
	if len(b) > maxWellKnownHandleBodyBytes {
		return "", fmt.Errorf("%w: handle could not be resolved via web: response body too large to be a did", ErrHandleNotFound)
	}

	maybeDid := string(bytes.TrimSpace(b))

	if _, err := atmos.ParseDID(maybeDid); err != nil {
		return "", fmt.Errorf("%w: handle could not be resolved via web: invalid did in document", ErrHandleNotFound)
	}

	return maybeDid, nil
}

func normalizeResolvableHandle(handle string) (string, error) {
	parsed, err := atmos.ParseHandle(handle)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrHandleNotFound, err)
	}
	if !parsed.AllowedTLD() {
		return "", fmt.Errorf("%w: handle TLD is invalid or disallowed", ErrHandleNotFound)
	}
	return parsed.Normalize().String(), nil
}

func resolveHandle(ctx context.Context, cli *http.Client, lookupTXT txtLookupFunc, handle string) (string, error) {
	if cli == nil {
		cli = httpclient.Robust()
	}

	normalized, err := normalizeResolvableHandle(handle)
	if err != nil {
		return "", err
	}

	maybeDidFromTxt, txtErr := resolveHandleFromTXT(ctx, lookupTXT, normalized)
	if txtErr == nil {
		return maybeDidFromTxt, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", fmt.Errorf("%w: txt: %v: %w", ErrHandleResolutionFailed, txtErr, ctxErr)
	}

	maybeDidFromWeb, webErr := ResolveHandleFromWellKnown(ctx, cli, normalized)
	if webErr == nil {
		return maybeDidFromWeb, nil
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", fmt.Errorf("%w: txt: %v; well-known: %v: %w", ErrHandleResolutionFailed, txtErr, webErr, ctxErr)
	}

	// Only report not-found when both methods answered definitively without a
	// DID. Fail closed to retryable resolution-failed if either lookup returned
	// anything else, while carrying both causes for operator logs.
	if !errors.Is(txtErr, ErrHandleNotFound) || !errors.Is(webErr, ErrHandleNotFound) {
		return "", fmt.Errorf("%w: txt: %v; well-known: %v", ErrHandleResolutionFailed, txtErr, webErr)
	}
	return "", fmt.Errorf("%w: txt: %v; well-known: %v", ErrHandleNotFound, txtErr, webErr)
}

func ResolveHandle(ctx context.Context, cli *http.Client, handle string) (string, error) {
	return resolveHandle(ctx, cli, net.DefaultResolver.LookupTXT, handle)
}

// DefaultPlcURL is the public PLC directory used when no override is configured.
const DefaultPlcURL = "https://plc.directory"

// NormalizePlcURL validates a PLC directory base URL and returns it without a
// trailing slash. An empty value yields DefaultPlcURL. Plain http is accepted
// so a local PLC directory can be used for testing.
func NormalizePlcURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultPlcURL, nil
	}

	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid plc url %q: %w", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("invalid plc url %q: scheme must be http or https", raw)
	}
	if u.Host == "" {
		return "", fmt.Errorf("invalid plc url %q: missing host", raw)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("invalid plc url %q: must not include a query or fragment", raw)
	}

	return strings.TrimRight(raw, "/"), nil
}

// plcBase returns plcURL without a trailing slash, or DefaultPlcURL if empty.
func plcBase(plcURL string) string {
	if plcURL == "" {
		return DefaultPlcURL
	}
	return strings.TrimRight(plcURL, "/")
}

// plcDidPattern bounds a did:plc identifier to a single path segment. Real
// identifiers are 24 characters of base32; this is looser, so tests' made-up
// DIDs still work, and strict enough that the DID can't add path or query.
var plcDidPattern = regexp.MustCompile(`^did:plc:[a-z0-9]{1,64}$`)

// webDidHostPattern is the hostname of a did:web, the only form atproto
// supports: no path, and no port.
var webDidHostPattern = regexp.MustCompile(`^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// DidToDocUrl returns the URL of the DID document for did. did:plc documents
// are fetched from plcURL (DefaultPlcURL when empty). The DID is pasted into
// the URL, so anything but a well-formed DID is refused: a path, query or
// "@" in it would otherwise choose what is fetched.
func DidToDocUrl(plcURL, did string) (string, error) {
	if strings.HasPrefix(did, "did:plc:") {
		if !plcDidPattern.MatchString(did) {
			return "", fmt.Errorf("invalid did:plc %q", did)
		}
		return fmt.Sprintf("%s/%s", plcBase(plcURL), did), nil
	} else if host, ok := strings.CutPrefix(did, "did:web:"); ok {
		if len(host) > 253 || !webDidHostPattern.MatchString(host) {
			return "", fmt.Errorf("invalid did:web %q", did)
		}
		// Hostnames are case-insensitive, so the host can't tell which
		// casing was asked for; the reference's URL parsing lowercases it
		// too. FetchDidDoc then requires the document's id to match the DID
		// exactly, so at most one casing of a did:web resolves.
		return fmt.Sprintf("https://%s/.well-known/did.json", strings.ToLower(host)), nil
	} else {
		return "", fmt.Errorf("did was not a supported did type")
	}
}

// FetchStatusError reports a non-200 HTTP response when fetching a DID document.
type FetchStatusError struct {
	StatusCode int
	Did        string
	URL        string
}

func (e *FetchStatusError) Error() string {
	return fmt.Sprintf("unable to find did doc at url. did: %s. url: %s", e.Did, e.URL)
}

// DidDocIdMismatchError reports a DID document whose id is not the DID it
// was fetched for.
type DidDocIdMismatchError struct {
	Did string
	Id  string
}

func (e *DidDocIdMismatchError) Error() string {
	return fmt.Sprintf("did document id %q does not match did %q", e.Id, e.Did)
}

// FetchDidDoc fetches the DID document for did. As in the reference
// resolver (packages/identity did/base-resolver.ts validateDidDoc), the
// document's id must equal did exactly, with no normalization: a document
// served for one DID is never accepted as another's.
func FetchDidDoc(ctx context.Context, cli *http.Client, plcURL, did string) (*DidDoc, error) {
	if cli == nil {
		cli = httpclient.Robust()
	}

	ustr, err := DidToDocUrl(plcURL, did)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, "GET", ustr, nil)
	if err != nil {
		return nil, err
	}

	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		io.Copy(io.Discard, resp.Body)
		return nil, &FetchStatusError{StatusCode: resp.StatusCode, Did: did, URL: ustr}
	}

	body, err := untrusted.Read(resp.Body)
	if err != nil {
		return nil, err
	}
	var diddoc DidDoc
	if err := untrusted.Decode(ctx, len(body), func() error { return json.Unmarshal(body, &diddoc) }); err != nil {
		return nil, err
	}
	if diddoc.Id != did {
		return nil, &DidDocIdMismatchError{Did: did, Id: diddoc.Id}
	}

	return &diddoc, nil
}

func FetchDidData(ctx context.Context, cli *http.Client, plcURL, did string) (*DidData, error) {
	if cli == nil {
		cli = httpclient.Robust()
	}

	ustr := fmt.Sprintf("%s/%s/data", plcBase(plcURL), did)

	req, err := http.NewRequestWithContext(ctx, "GET", ustr, nil)
	if err != nil {
		return nil, err
	}

	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		io.Copy(io.Discard, resp.Body)
		return nil, fmt.Errorf("could not find identity in plc registry")
	}

	var diddata DidData
	if err := json.NewDecoder(resp.Body).Decode(&diddata); err != nil {
		return nil, err
	}

	return &diddata, nil
}

func FetchDidAuditLog(ctx context.Context, cli *http.Client, plcURL, did string) (DidAuditLog, error) {
	if cli == nil {
		cli = httpclient.Robust()
	}

	ustr := fmt.Sprintf("%s/%s/log/audit", plcBase(plcURL), did)

	req, err := http.NewRequestWithContext(ctx, "GET", ustr, nil)
	if err != nil {
		return nil, err
	}

	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		io.Copy(io.Discard, resp.Body)
		return nil, fmt.Errorf("could not find identity in plc registry")
	}

	var didlog DidAuditLog
	if err := json.NewDecoder(resp.Body).Decode(&didlog); err != nil {
		return nil, err
	}

	return didlog, nil
}

func ResolveService(ctx context.Context, cli *http.Client, plcURL, did string) (string, error) {
	if cli == nil {
		cli = httpclient.Robust()
	}

	diddoc, err := FetchDidDoc(ctx, cli, plcURL, did)
	if err != nil {
		return "", err
	}

	var service string
	for _, svc := range diddoc.Service {
		if svc.Id == "#atproto_pds" {
			service = svc.ServiceEndpoint
		}
	}

	if service == "" {
		return "", fmt.Errorf("could not find atproto_pds service in identity services")
	}

	return service, nil
}
