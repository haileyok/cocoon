package constants

import "time"

const (
	MaxDpopAge         = 10 * time.Second
	DpopCheckTolerance = 30 * time.Second

	NonceSecretByteLength = 32

	NonceMaxRotationInterval = DpopNonceMaxAge / 3
	NonceMinRotationInterval = 1 * time.Second

	// ReplayCacheMaxEntries caps each replay cache (DPoP proof jtis, client
	// assertion jtis). Live entries are never evicted; at the cap new
	// credentials are refused. An entry is a 32-byte digest and an expiry.
	ReplayCacheMaxEntries = 2_000_000

	// DpopReplayTTL is how long a DPoP proof's jti is remembered: a proof is
	// accepted while its iat is at most DpopNonceMaxAge+DpopCheckTolerance
	// old, and iat may be up to DpopCheckTolerance in the future.
	DpopReplayTTL = DpopNonceMaxAge + 2*DpopCheckTolerance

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
