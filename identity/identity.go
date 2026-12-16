package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/haileyok/cocoon/internal/httpclient"
	"github.com/jcalabro/atmos"
)

type txtLookupFunc func(ctx context.Context, name string) ([]string, error)

func parseHandleTXTRecords(recs []string) (string, error) {
	var found string
	for _, rec := range recs {
		did, ok := strings.CutPrefix(rec, "did=")
		if !ok {
			continue
		}
		if found != "" {
			return "", fmt.Errorf("handle could not be resolved via txt: multiple did records found")
		}
		if _, err := atmos.ParseDID(did); err != nil {
			return "", fmt.Errorf("handle could not be resolved via txt: invalid did in record")
		}
		found = did
	}
	if found == "" {
		return "", fmt.Errorf("handle could not be resolved via txt: no record found")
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
		return "", fmt.Errorf("handle could not be resolved via txt: %w", err)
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
		return "", fmt.Errorf("handle could not be resolved via web: %w", err)
	}

	resp, err := cli.Do(req)
	if err != nil {
		return "", fmt.Errorf("handle could not be resolved via web: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return "", fmt.Errorf("handle could not be resolved via web: invalid status code %d", resp.StatusCode)
	}

	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("handle could not be resolved via web: %w", err)
	}

	maybeDid := string(bytes.TrimSpace(b))

	if _, err := atmos.ParseDID(maybeDid); err != nil {
		return "", fmt.Errorf("handle could not be resolved via web: invalid did in document")
	}

	return maybeDid, nil
}

func resolveHandle(ctx context.Context, cli *http.Client, lookupTXT txtLookupFunc, handle string) (string, error) {
	if cli == nil {
		cli = httpclient.Robust()
	}

	parsed, err := atmos.ParseHandle(handle)
	if err != nil {
		return "", err
	}
	if !parsed.AllowedTLD() {
		return "", fmt.Errorf("handle TLD is invalid or disallowed")
	}
	normalized := parsed.Normalize().String()

	if maybeDidFromTxt, err := resolveHandleFromTXT(ctx, lookupTXT, normalized); err == nil {
		return maybeDidFromTxt, nil
	} else if ctxErr := ctx.Err(); ctxErr != nil {
		return "", fmt.Errorf("handle could not be resolved: %w", ctxErr)
	}

	if maybeDidFromWeb, err := ResolveHandleFromWellKnown(ctx, cli, normalized); err == nil {
		return maybeDidFromWeb, nil
	} else if ctxErr := ctx.Err(); ctxErr != nil {
		return "", fmt.Errorf("handle could not be resolved: %w", ctxErr)
	}

	return "", fmt.Errorf("handle could not be resolved")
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

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	var diddoc DidDoc
	if err := json.Unmarshal(body, &diddoc); err != nil {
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
