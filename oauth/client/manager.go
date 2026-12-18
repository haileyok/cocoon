package client

import (
	"context"
	"log/slog"
	"net/http"

	"github.com/haileyok/cocoon/internal/untrusted"
)

const userAgent = "Cocoon (+https://github.com/haileyok/cocoon)"

// cacheLimits are what is kept of clients' metadata, and as much again of their keys, and
// of both for clients in use.
// Real ones take a few KB. One that isn't kept is fetched each time.
var cacheLimits = untrusted.Limits{Entries: 500, Bytes: 16 << 20, EntryBytes: 128 << 10}

type Manager struct {
	cli      *http.Client
	logger   *slog.Logger
	keys     *documents[[]Key]
	metadata *documents[*Metadata]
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

	return &Manager{
		cli:      withoutRedirects(args.Cli),
		logger:   args.Logger,
		keys:     newDocuments[[]Key](keysFor),
		metadata: newDocuments[*Metadata](metadataFor),
	}
}

// GetClient looks up a client. Its errors are *oautherr.Error: safe to send, with
// the cause kept for logs.
func (cm *Manager) GetClient(ctx context.Context, clientId string) (*Client, error) {
	metadata, err := cm.GetMetadata(ctx, clientId)
	if err != nil {
		return nil, err
	}

	var keys []Key
	if metadata.TokenEndpointAuthMethod == "private_key_jwt" {
		if metadata.JWKS != nil {
			keys = metadata.JWKS.Keys
		} else if keys, err = cm.getClientKeys(ctx, *metadata.JWKSURI); err != nil {
			return nil, unobtainable(`Unable to obtain jwks from "`+*metadata.JWKSURI+`" for "`+clientId+`"`, err)
		}
	}
	return &Client{Metadata: metadata, Keys: keys}, nil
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
	if params, ok := parseLoopbackClientID(clientId); ok {
		return loopbackMetadata(clientId, params)
	}

	u, err := parseClientID(clientId)
	if err != nil {
		return nil, err
	}

	// The document is looked up, cached and checked under the URL's normal form,
	// as in the reference. The client is still known by the id it sent.
	metadata, err := cm.metadata.get(ctx, u.href(), func(ctx context.Context) (metadata *Metadata, err error) {
		b, err := cm.fetchDocument(ctx, u, true)
		if err != nil {
			return nil, err
		}
		err = untrusted.Decode(ctx, len(b), func() (err error) { metadata, err = parseMetadata(u.href(), b); return err })
		if err != nil {
			return nil, err
		}
		return metadata, validateForClientID(u, metadata)
	})
	if err != nil {
		return nil, err
	}

	if metadata.ClientID != clientId {
		named := *metadata
		named.ClientID = clientId
		metadata = &named
	}
	return metadata, nil
}

func (cm *Manager) getClientKeys(ctx context.Context, jwksURI string) ([]Key, error) {
	return cm.keys.get(ctx, jwksURI, func(ctx context.Context) (keys []Key, err error) {
		u, err := parseWebURL(jwksURI)
		if err != nil {
			return nil, &documentError{reason: "Invalid URL"}
		}
		b, err := cm.fetchDocument(ctx, u, false)
		if err != nil {
			return nil, err
		}
		err = untrusted.Decode(ctx, len(b), func() (err error) { keys, err = parseJWKS(b); return err })
		return keys, err
	})
}

// InUse says that a user of this server has a session with the client, or a code for one.
// Its documents are then not pushed out by those of clients that anyone can name.
func (cm *Manager) InUse(clientId string) {
	if _, ok := parseLoopbackClientID(clientId); ok {
		return
	}
	u, err := parseClientID(clientId)
	if err != nil {
		return
	}
	cm.metadata.use(u.href())
	if metadata, _, _ := cm.metadata.known(u.href()); metadata != nil && metadata.JWKSURI != nil {
		cm.keys.use(*metadata.JWKSURI)
	}
}
