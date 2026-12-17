package constants

import "time"

const (
	// A DPoP proof is accepted while its iat is at most
	// DpopProofMaxAge+DpopClockTolerance in the past and DpopClockTolerance in
	// the future: the reference's maxTokenAge and clockTolerance. Devices whose
	// clock is off by minutes are common, and the server's nonce, not iat, is
	// what shows that a proof is fresh.
	DpopProofMaxAge    = 10 * time.Second
	DpopClockTolerance = DpopNonceMaxAge

	NonceSecretByteLength = 32

	// A nonce is accepted for three rotation intervals.
	NonceMaxRotationInterval = DpopNonceMaxAge / 3
	NonceMinRotationInterval = 1 * time.Second

	// Replay cache limits. Live entries are never evicted: a pool, or a
	// namespace's share of it, at its cap refuses new credentials (503).
	// Entries are about 100 bytes, so the defaults bound the five pools to
	// about 60 MiB in all, sized for a home server.
	//
	// DPoP proofs at PAR, per pool and per client_id.
	ParProofReplayMax       = 100_000
	ParProofReplayPerClient = 10_000
	// DPoP proofs at the token endpoint, per pool and per account. Only
	// requests with a valid code or refresh token are recorded.
	TokenProofReplayMax        = 100_000
	TokenProofReplayPerAccount = 1_000
	// DPoP proofs on resource requests, per pool and per account: one
	// account may make about 100 authenticated requests a second over the
	// proof window before only its own requests are refused.
	ResourceProofReplayMax        = 250_000
	ResourceProofReplayPerAccount = 25_000
	// Client assertions, per pool (PAR, token) and per client_id.
	ClientAssertionReplayMax       = 100_000
	ClientAssertionReplayPerClient = 10_000

	// DpopReplayTTL is the longest a DPoP proof's jti is remembered. Each is
	// kept until its own proof's iat is too old, so a proof from a correct
	// clock takes a little over half of this; only one from a clock that is
	// DpopClockTolerance fast takes all of it. The extra second covers the
	// boundary, as for client assertions.
	DpopReplayTTL = DpopProofMaxAge + 2*DpopClockTolerance + time.Second

	ClientAssertionTypeJwtBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	ParExpiresIn                 = 5 * time.Minute

	ClientAssertionMaxAge    = 1 * time.Minute
	ClientAssertionClockSkew = 30 * time.Second

	// How long a PKCE code challenge can't be used again, as in the
	// reference, and how many of them are remembered.
	CodeChallengeReplayTTL = 24 * time.Hour
	CodeChallengeReplayMax = 50_000

	DeviceIdPrefix      = "dev-"
	DeviceIdBytesLength = 16

	SessionIdPrefix      = "ses-"
	SessionIdBytesLength = 16

	RefreshTokenPrefix      = "ref-"
	RefreshTokenBytesLength = 32

	RequestIdPrefix      = "req-"
	RequestIdBytesLength = 16
	RequestUriPrefix     = "urn:ietf:params:oauth:request_uri:"

	CodePrefix      = "cod-"
	CodeBytesLength = 32

	TokenIdPrefix      = "tok-"
	TokenIdBytesLength = 16

	TokenMaxAge = 60 * time.Minute

	AuthorizationInactivityTimeout = 5 * time.Minute

	DpopNonceMaxAge = 3 * time.Minute

	ConfidentialClientSessionLifetime = 2 * 365 * 24 * time.Hour // 2 years
	ConfidentialClientRefreshLifetime = 3 * 30 * 24 * time.Hour  // 3 months

	PublicClientSessionLifetime = 2 * 7 * 24 * time.Hour // 2 weeks
	PublicClientRefreshLifetime = PublicClientSessionLifetime
)
