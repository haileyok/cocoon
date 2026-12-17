package client

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	cache "github.com/go-pkgz/expirable-cache/v3"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

const userAgent = "Cocoon (+https://github.com/haileyok/cocoon)"

type Manager struct {
	cli           *http.Client
	logger        *slog.Logger
	jwksCache     cache.Cache[string, jwk.Set]
	metadataCache cache.Cache[string, *Metadata]
}

type ManagerArgs struct {
	Cli    *http.Client
	Logger *slog.Logger
}

func NewManager(args ManagerArgs) *Manager {
	if args.Logger == nil {
		args.Logger = slog.Default()
	}

	if args.Cli == nil {
		args.Cli = http.DefaultClient
	}

	jwksCache := cache.NewCache[string, jwk.Set]().WithLRU().WithMaxKeys(500).WithTTL(5 * time.Minute)
	metadataCache := cache.NewCache[string, *Metadata]().WithLRU().WithMaxKeys(500).WithTTL(5 * time.Minute)

	return &Manager{
		cli:           args.Cli,
		logger:        args.Logger,
		jwksCache:     jwksCache,
		metadataCache: metadataCache,
	}
}

// GetClient looks up a client. Its errors are *oautherr.Error: safe to send, with
// the cause kept for logs.
func (cm *Manager) GetClient(ctx context.Context, clientId string) (*Client, error) {
	metadata, err := cm.GetMetadata(ctx, clientId)
	if err != nil {
		return nil, err
	}

	var jwks jwk.Set
	if metadata.TokenEndpointAuthMethod == "private_key_jwt" {
		if metadata.JWKS != nil && len(metadata.JWKS.Keys) > 0 {
			s := jwk.NewSet()
			for _, rawKey := range metadata.JWKS.Keys {
				b, err := json.Marshal(rawKey)
				if err != nil {
					return nil, unobtainable(`Unable to obtain client metadata for "`+clientId+`"`, err)
				}
				k, err := helpers.ParseJWKFromBytes(b)
				if err != nil {
					return nil, unobtainable(`Unable to obtain client metadata for "`+clientId+`"`, err)
				}
				s.AddKey(k)
			}
			jwks = s
		} else if metadata.JWKSURI != nil {
			maybeJwks, err := cm.getClientJwks(ctx, clientId, *metadata.JWKSURI)
			if err != nil {
				return nil, unobtainable(`Unable to obtain jwks from "`+*metadata.JWKSURI+`" for "`+clientId+`"`, err)
			}

			jwks = maybeJwks
		} else {
			return nil, invalidMetadata("private_key_jwt auth method requires jwks or jwks_uri")
		}
	}

	return &Client{
		Metadata:          metadata,
		JWKS:              jwks,
		IsLocalhostClient: isLocalhostClientID(clientId),
	}, nil
}

// GetMetadata returns a client's metadata without resolving its JWKS. Use it
// when only display details (name, URI, logo) are needed.
func (cm *Manager) GetMetadata(ctx context.Context, clientId string) (*Metadata, error) {
	metadata, err := cm.getClientMetadata(ctx, clientId)
	if err != nil {
		return nil, unobtainable(`Unable to obtain client metadata for "`+clientId+`"`, err)
	}
	return metadata, nil
}

func (cm *Manager) getClientMetadata(ctx context.Context, clientId string) (*Metadata, error) {
	if isLocalhostClientID(clientId) {
		return buildLocalhostVirtualMetadata(clientId)
	}

	cached, ok := cm.metadataCache.Get(clientId)
	if !ok {
		req, err := http.NewRequestWithContext(ctx, "GET", clientId, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", userAgent)

		resp, err := cm.cli.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			io.Copy(io.Discard, resp.Body)
			return nil, &documentError{reason: http.StatusText(resp.StatusCode)}
		}

		b, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("reading the response: %w", err)
		}

		validated, err := validateAndParseMetadata(clientId, b)
		if err != nil {
			return nil, err
		}

		cm.metadataCache.Set(clientId, validated, 10*time.Minute)

		return validated, nil
	} else {
		return cached, nil
	}
}

func (cm *Manager) getClientJwks(ctx context.Context, clientId, jwksUri string) (jwk.Set, error) {
	jwks, ok := cm.jwksCache.Get(clientId)
	if !ok {
		req, err := http.NewRequestWithContext(ctx, "GET", jwksUri, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", userAgent)

		resp, err := cm.cli.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			io.Copy(io.Discard, resp.Body)
			return nil, &documentError{reason: http.StatusText(resp.StatusCode)}
		}

		s, err := jwk.ParseReader(resp.Body)
		if err != nil {
			return nil, &documentError{reason: "Unable to parse response as JSON", cause: err}
		}

		if s.Len() == 0 {
			return nil, invalidMetadata("private_key_jwt auth method requires at least one key in jwks")
		}

		jwks = s
		cm.jwksCache.Set(clientId, jwks, 5*time.Minute)
	}

	return jwks, nil
}

func validateAndParseMetadata(clientId string, b []byte) (*Metadata, error) {
	var metadataMap map[string]any
	if err := json.Unmarshal(b, &metadataMap); err != nil {
		return nil, &documentError{reason: "Unable to parse response as JSON", cause: err}
	}

	_, jwksOk := metadataMap["jwks"].(string)
	_, jwksUriOk := metadataMap["jwks_uri"].(string)
	if jwksOk && jwksUriOk {
		return nil, invalidMetadata("jwks_uri and jwks are mutually exclusive")
	}

	for _, k := range []string{
		"default_max_age",
		"userinfo_signed_response_alg",
		"id_token_signed_response_alg",
		"userinfo_encryhpted_response_alg",
		"authorization_encrypted_response_enc",
		"authorization_encrypted_response_alg",
		"tls_client_certificate_bound_access_tokens",
	} {
		_, kOk := metadataMap[k]
		if kOk {
			return nil, invalidMetadata(`Unsupported "%s" parameter`, k)
		}
	}

	var metadata Metadata
	if err := json.Unmarshal(b, &metadata); err != nil {
		return nil, &documentError{reason: "Unable to parse response as JSON", cause: err}
	}

	if metadata.ClientURI == "" {
		u, err := url.Parse(metadata.ClientID)
		if err != nil {
			return nil, invalidMetadata("client_id does not match")
		}
		u.RawPath = ""
		u.RawQuery = ""
		metadata.ClientURI = u.String()
	}

	u, err := url.Parse(metadata.ClientURI)
	if err != nil {
		return nil, invalidMetadata("client_uri hostname is invalid")
	}

	if metadata.ClientName == "" {
		metadata.ClientName = metadata.ClientURI
	}

	if isLocalHostname(u.Hostname()) {
		return nil, invalidMetadata("client_uri hostname is invalid")
	}

	if metadata.Scope == "" {
		return nil, invalidMetadata("Missing scope property")
	}

	scopes := strings.Split(metadata.Scope, " ")
	if !slices.Contains(scopes, "atproto") {
		return nil, invalidMetadata(`Missing "atproto" scope`)
	}

	scopesMap := map[string]bool{}
	for _, scope := range scopes {
		if scopesMap[scope] {
			return nil, invalidMetadata(`Duplicate scope "%s"`, scope)
		}

		// TODO: check for unsupported scopes

		scopesMap[scope] = true
	}

	grantTypesMap := map[string]bool{}
	for _, gt := range metadata.GrantTypes {
		if grantTypesMap[gt] {
			return nil, invalidMetadata(`Duplicate grant type "%s"`, gt)
		}

		switch gt {
		case "implicit":
			return nil, invalidMetadata(`Grant type "%s" is not allowed`, gt)
		case "authorization_code", "refresh_token":
			// TODO check if this grant type is supported
		default:
			return nil, invalidMetadata(`Grant type "%s" is not supported`, gt)
		}

		grantTypesMap[gt] = true
	}

	if metadata.ClientID != clientId {
		return nil, invalidMetadata("client_id does not match")
	}

	subjectType, subjectTypeOk := metadataMap["subject_type"].(string)
	if subjectTypeOk && subjectType != "public" {
		return nil, invalidMetadata(`Only "public" subject_type is supported`)
	}

	switch metadata.TokenEndpointAuthMethod {
	case "none":
		if metadata.TokenEndpointAuthSigningAlg != "" {
			return nil, invalidMetadata(`token_endpoint_auth_method "none" must not have token_endpoint_auth_signing_alg`)
		}
	case "private_key_jwt":
		if metadata.JWKS == nil && metadata.JWKSURI == nil {
			return nil, invalidMetadata("private_key_jwt auth method requires jwks or jwks_uri")
		}

		if metadata.JWKS != nil && len(metadata.JWKS.Keys) == 0 {
			return nil, invalidMetadata("private_key_jwt auth method requires at least one key in jwks")
		}

		if metadata.TokenEndpointAuthSigningAlg == "" {
			return nil, invalidMetadata("Missing token_endpoint_auth_signing_alg client metadata")
		}
	default:
		return nil, invalidMetadata(`Unsupported client authentication method "%s". Make sure "token_endpoint_auth_method" is set to one of: "none", "private_key_jwt"`, metadata.TokenEndpointAuthMethod)
	}

	if !metadata.DpopBoundAccessTokens {
		return nil, invalidMetadata(`"dpop_bound_access_tokens" must be true`)
	}

	if !slices.Contains(metadata.ResponseTypes, "code") {
		return nil, invalidMetadata(`response_types must include "code"`)
	}

	if !slices.Contains(metadata.GrantTypes, "authorization_code") {
		return nil, invalidMetadata(`The "code" response type requires that "grant_types" contains "authorization_code"`)
	}

	if len(metadata.RedirectURIs) == 0 {
		return nil, invalidMetadata("At least one redirect_uri is required")
	}

	if metadata.ApplicationType == "native" && metadata.TokenEndpointAuthMethod != "none" {
		return nil, invalidMetadata(`Native clients must authenticate using "none" method`)
	}

	for _, ruri := range metadata.RedirectURIs {
		u, err := url.Parse(ruri)
		if err != nil {
			return nil, invalidRedirectURI("Invalid redirect URI")
		}

		if u.User != nil && u.User.String() != "" {
			return nil, invalidRedirectURI("Redirect URI %s must not contain credentials", ruri)
		}

		switch true {
		case u.Hostname() == "localhost":
			return nil, invalidRedirectURI("Loopback redirect URI %s is not allowed (use explicit IPs instead)", ruri)
		case u.Hostname() == "127.0.0.1", u.Hostname() == "[::1]":
			if metadata.ApplicationType != "native" {
				return nil, invalidRedirectURI("Loopback redirect URIs are only allowed for native apps")
			}

			if u.Scheme != "http" {
				return nil, invalidRedirectURI("Loopback redirect URI %s must use HTTP", ruri)
			}
		case u.Scheme == "http":
			return nil, invalidRedirectURI(`Only loopback redirect URIs are allowed to use the "http" scheme`)
		case u.Scheme == "https":
			if isLocalHostname(u.Hostname()) {
				return nil, invalidRedirectURI(`Redirect URI "%s"'s domain name must not be a local hostname`, ruri)
			}
		case strings.Contains(u.Scheme, "."):
			if metadata.ApplicationType != "native" {
				return nil, invalidRedirectURI("Private-Use URI Scheme redirect URI are only allowed for native apps")
			}

			revdomain := reverseDomain(u.Scheme)

			if isLocalHostname(revdomain) {
				return nil, invalidRedirectURI("Private-use URI Scheme redirect URI must not be a local hostname")
			}

			if strings.HasPrefix(u.String(), fmt.Sprintf("%s://", u.Scheme)) || u.Hostname() != "" || u.Port() != "" {
				return nil, invalidRedirectURI("Private-Use URI Scheme must be in the form <scheme>:/{path} (notice the single slash!) as per RFC 8252")
			}
		default:
			return nil, invalidRedirectURI("Invalid redirect URI scheme \"%s:\"", u.Scheme)
		}
	}

	return &metadata, nil
}

func isLocalhostClientID(clientId string) bool {
	u, err := url.Parse(clientId)
	if err != nil {
		return false
	}
	return u.Scheme == "http" &&
		u.Hostname() == "localhost" &&
		u.Port() == "" &&
		(u.Path == "" || u.Path == "/")
}

func buildLocalhostVirtualMetadata(clientId string) (*Metadata, error) {
	u, err := url.Parse(clientId)
	if err != nil {
		return nil, invalidMetadata(`Invalid client ID "%s"`, clientId)
	}

	q := u.Query()

	redirectURIs := q["redirect_uri"]
	if len(redirectURIs) == 0 {
		redirectURIs = []string{"http://127.0.0.1/", "http://[::1]/"}
	}

	for _, ruri := range redirectURIs {
		ru, err := url.Parse(ruri)
		if err != nil {
			return nil, invalidMetadata(`Invalid client ID "%s"`, clientId)
		}
		if ru.Scheme != "http" || !isLoopbackHost(ru.Hostname()) {
			return nil, invalidMetadata(`Invalid client ID "%s"`, clientId)
		}
	}

	scope := q.Get("scope")
	if scope == "" {
		scope = "atproto"
	} else if !slices.Contains(strings.Split(scope, " "), "atproto") {
		scope = "atproto " + scope
	}

	return &Metadata{
		ClientID:                clientId,
		ClientName:              "Development client",
		ClientURI:               "http://localhost",
		RedirectURIs:            redirectURIs,
		GrantTypes:              []string{"authorization_code", "refresh_token"},
		ResponseTypes:           []string{"code"},
		ApplicationType:         "native",
		DpopBoundAccessTokens:   true,
		Scope:                   scope,
		TokenEndpointAuthMethod: "none",
	}, nil
}

func isLoopbackHost(hostname string) bool {
	return hostname == "localhost" || hostname == "127.0.0.1" || hostname == "::1"
}

func isLocalHostname(hostname string) bool {
	pts := strings.Split(hostname, ".")
	if len(pts) < 2 {
		return true
	}

	tld := strings.ToLower(pts[len(pts)-1])
	return tld == "test" || tld == "local" || tld == "localhost" || tld == "invalid" || tld == "example"
}

func reverseDomain(domain string) string {
	pts := strings.Split(domain, ".")
	slices.Reverse(pts)
	return strings.Join(pts, ".")
}
