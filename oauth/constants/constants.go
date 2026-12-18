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

	// Used DPoP proofs are remembered until their nonce is no longer accepted,
	// at most three minutes. Live entries are never evicted: a pool, or a
	// namespace's share of it, at its cap refuses new credentials (503). The
	// proofs may take a sixteenth of the memory that is free at the start, within
	// these bounds, or ProofMemoryDefault where that can't be told. Requests with an
	// access token have 5/8 of it, token requests 1/4 and PAR 1/8. A proof takes at
	// most 14 bytes, so that 16 MB are enough for 3,800 requests a second, 64 MB for
	// 16,000 and 96 MB for 24,000.
	ProofMemoryMin     = 16 << 20
	ProofMemoryMax     = 96 << 20
	ProofMemoryDefault = 32 << 20

	// One account or client may hold at most 1/share of what is free. Accounts are
	// many. A client may have all accounts as its users.
	ReplayAccountShare = 16
	ReplayClientShare  = 2
	// And no account more than this. At the token endpoint only requests with a
	// valid code or refresh token are recorded. One account may make about 140
	// authenticated requests a second before only its own requests are refused.
	TokenProofReplayPerAccount    = 1_000
	ResourceProofReplayPerAccount = 25_000

	// Client assertions. At the token endpoint one client alone may refresh at
	// least 1,000 tokens a second.
	ParAssertionMemory   = 4 << 20
	TokenAssertionMemory = 8 << 20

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
