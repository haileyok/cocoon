package provider

import (
	"log/slog"
	"sync"
	"time"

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

	now func() time.Time // of client assertions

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

// assertionGeneration is the generation of an assertion that is accepted until t: the
// half minute in which that ends. It goes by the system's clock, as the assertion's
// times do. So when that is set back, a used assertion may be accepted again that is
// forgotten already.
func assertionGeneration(t time.Time) int64 { return t.Unix() / 30 }

func NewProvider(args Args) *Provider {
	logger := args.DpopManagerArgs.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if args.ParAssertionLimits == (dpop.ReplayLimits{}) {
		args.ParAssertionLimits = dpop.ReplayLimits{Bytes: constants.ParAssertionMemory, FreeShare: constants.ReplayClientShare}
	}
	if args.TokenAssertionLimits == (dpop.ReplayLimits{}) {
		args.TokenAssertionLimits = dpop.ReplayLimits{Bytes: constants.TokenAssertionMemory, FreeShare: constants.ReplayClientShare}
	}
	p := &Provider{
		ClientManager: client.NewManager(args.ClientManagerArgs),
		DpopManager:   dpop.NewManager(args.DpopManagerArgs),
		hostname:      args.Hostname,
		now:           time.Now,

		codeChallenges: cache.NewCache[string, struct{}]().WithLRU().WithMaxKeys(constants.CodeChallengeReplayMax).WithTTL(constants.CodeChallengeReplayTTL),
	}
	p.clientAuthReplay = dpop.NewReplayCache(func() int64 { return assertionGeneration(p.now()) }, logger,
		dpop.ReplayPool{Name: "client assertions at PAR", ReplayLimits: args.ParAssertionLimits},
		dpop.ReplayPool{Name: "client assertions of token requests", ReplayLimits: args.TokenAssertionLimits},
	)
	return p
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
