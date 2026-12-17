package client

import (
	"context"
	"encoding/json"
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
		cli:           withoutRedirects(args.Cli),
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
		Metadata: metadata,
		JWKS:     jwks,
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

	u, err := parseClientID(clientId)
	if err != nil {
		return nil, err
	}

	// The document is looked up, cached and checked under the URL's normal form,
	// as in the reference. The client is still known by the id it sent.
	metadata, ok := cm.metadataCache.Get(u.href())
	if !ok {
		b, err := cm.fetchDocument(ctx, u, true)
		if err != nil {
			return nil, err
		}

		metadata, err = parseMetadata(u.href(), b)
		if err != nil {
			return nil, err
		}
		if err := validateForClientID(u, metadata); err != nil {
			return nil, err
		}

		cm.metadataCache.Set(u.href(), metadata, 10*time.Minute)
	}

	if metadata.ClientID != clientId {
		named := *metadata
		named.ClientID = clientId
		metadata = &named
	}
	return metadata, nil
}

func (cm *Manager) getClientJwks(ctx context.Context, clientId, jwksUri string) (jwk.Set, error) {
	jwks, ok := cm.jwksCache.Get(clientId)
	if !ok {
		u, err := parseWebURL(jwksUri)
		if err != nil {
			return nil, &documentError{reason: "Invalid URL"}
		}
		b, err := cm.fetchDocument(ctx, u, false)
		if err != nil {
			return nil, err
		}

		s, err := jwk.Parse(b)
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
		ru, err := parseWebURL(ruri)
		if err != nil || ru.scheme != "http" || !isLoopbackHost(ru.host) {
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
