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
	// client assertion until the assertion could no longer be accepted. A
	// jti is single-use across PAR and token, but each has its own pool, so
	// a flood of assertions at PAR cannot refuse refreshes.
	clientAuthReplay *dpop.ReplayCache
}

type Args struct {
	Hostname          string
	ClientManagerArgs client.ManagerArgs
	DpopManagerArgs   dpop.ManagerArgs
	// Client assertion replay limits for PAR and token requests; a zero
	// value means the default from constants.
	ParAssertionLimits   dpop.ReplayLimits
	TokenAssertionLimits dpop.ReplayLimits
}

// Pools of clientAuthReplay.
const (
	parAssertionPool = iota
	tokenAssertionPool
)

func NewProvider(args Args) *Provider {
	def := dpop.ReplayLimits{Max: constants.ClientAssertionReplayMax, MaxPerNamespace: constants.ClientAssertionReplayPerClient}
	if args.ParAssertionLimits == (dpop.ReplayLimits{}) {
		args.ParAssertionLimits = def
	}
	if args.TokenAssertionLimits == (dpop.ReplayLimits{}) {
		args.TokenAssertionLimits = def
	}
	return &Provider{
		ClientManager: client.NewManager(args.ClientManagerArgs),
		DpopManager:   dpop.NewManager(args.DpopManagerArgs),
		hostname:      args.Hostname,

		clientAuthReplay: dpop.NewReplayCache(args.ParAssertionLimits, args.TokenAssertionLimits),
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
