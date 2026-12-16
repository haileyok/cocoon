package provider

import (
	"github.com/haileyok/cocoon/oauth/client"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/dpop"
)

type Provider struct {
	ClientManager *client.Manager
	DpopManager   *dpop.Manager

	hostname string

	// clientAuthReplay holds the jti of every accepted private_key_jwt
	// client assertion until the assertion could no longer be accepted.
	clientAuthReplay *dpop.ReplayCache
}

type Args struct {
	Hostname          string
	ClientManagerArgs client.ManagerArgs
	DpopManagerArgs   dpop.ManagerArgs
	// ClientAssertionCacheSize caps the client assertion replay cache;
	// 0 means constants.ReplayCacheMaxEntries.
	ClientAssertionCacheSize int
}

func NewProvider(args Args) *Provider {
	if args.ClientAssertionCacheSize == 0 {
		args.ClientAssertionCacheSize = constants.ReplayCacheMaxEntries
	}
	return &Provider{
		ClientManager: client.NewManager(args.ClientManagerArgs),
		DpopManager:   dpop.NewManager(args.DpopManagerArgs),
		hostname:      args.Hostname,

		clientAuthReplay: dpop.NewReplayCache(args.ClientAssertionCacheSize),
	}
}

// Issuer is this authorization server's issuer identifier, as published in
// its metadata.
func (p *Provider) Issuer() string {
	return "https://" + p.hostname
}

func (p *Provider) NextNonce() string {
	return p.DpopManager.NextNonce()
}
