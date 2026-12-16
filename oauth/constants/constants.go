package constants

import "time"

const (
	MaxDpopAge         = 10 * time.Second
	DpopCheckTolerance = 30 * time.Second

	NonceSecretByteLength = 32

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

	// DpopReplayTTL is how long a DPoP proof's jti is remembered: a proof is
	// accepted while its iat is at most DpopNonceMaxAge+DpopCheckTolerance
	// old, and iat may be up to DpopCheckTolerance in the future. The extra
	// second covers the boundary, as for client assertions.
	DpopReplayTTL = DpopNonceMaxAge + 2*DpopCheckTolerance + time.Second

	ClientAssertionTypeJwtBearer = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	ParExpiresIn                 = 5 * time.Minute

	ClientAssertionMaxAge    = 1 * time.Minute
	ClientAssertionClockSkew = 30 * time.Second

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
