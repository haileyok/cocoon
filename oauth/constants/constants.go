package constants

import "time"

const (
	MaxDpopAge         = 10 * time.Second
	DpopCheckTolerance = 30 * time.Second

	NonceSecretByteLength = 32

	NonceMaxRotationInterval = DpopNonceMaxAge / 3
	NonceMinRotationInterval = 1 * time.Second

	// ReplayCacheMaxEntries caps each replay cache: DPoP proof jtis at the
	// OAuth endpoints, DPoP proof jtis on resource requests, and client
	// assertion jtis. Live entries are never evicted; at the cap new
	// credentials are refused (503). Sized for a home server: about 25 MiB
	// per full cache, and well above what real traffic holds (see the PR).
	ReplayCacheMaxEntries = 250_000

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
