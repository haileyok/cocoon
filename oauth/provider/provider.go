package provider

import (
	"sync"

	cache "github.com/go-pkgz/expirable-cache/v3"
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

	codeChallengesMu sync.Mutex
	codeChallenges   cache.Cache[string, struct{}]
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
		codeChallenges:   cache.NewCache[string, struct{}]().WithLRU().WithMaxKeys(constants.CodeChallengeReplayMax).WithTTL(constants.CodeChallengeReplayTTL),
	}
}

// UseCodeChallenge records the PKCE challenge of a code being exchanged, and
// reports whether it is new. A client that uses a verifier twice gives
// whoever saw the first one the means to exchange a code stolen later. Only a
// completed sign-in records a challenge, so the cap is hard to reach, and the
// oldest then goes first: this is a second line of defence.
func (p *Provider) UseCodeChallenge(challenge string) bool {
	p.codeChallengesMu.Lock()
	defer p.codeChallengesMu.Unlock()
	if _, used := p.codeChallenges.Get(challenge); used {
		return false
	}
	p.codeChallenges.Set(challenge, struct{}{}, 0)
	return true
}

// Issuer is this authorization server's issuer identifier, as published in
// its metadata.
func (p *Provider) Issuer() string {
	return "https://" + p.hostname
}

func (p *Provider) NextNonce() string {
	return p.DpopManager.NextNonce()
}
