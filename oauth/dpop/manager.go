package dpop

import (
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

type Manager struct {
	nonce *Nonce
	// Proof jtis are recorded by the caller once the request is otherwise
	// valid. OAuth endpoint proofs go in oauthJTIs, with separate capacity
	// for PAR and token requests so a PAR flood cannot refuse refreshes;
	// resource request proofs go in resourceJTIs. The two caches never see
	// the same proof legitimately: a resource proof must carry "ath" and an
	// OAuth endpoint proof must not.
	oauthJTIs    *ReplayCache
	resourceJTIs *ReplayCache
	logger       *slog.Logger
	hostname     string
	now          func() time.Time
}

// Pools of oauthJTIs.
const (
	parProofPool = iota
	tokenProofPool
)

type ManagerArgs struct {
	NonceSecret           []byte
	NonceRotationInterval time.Duration
	OnNonceSecretCreated  func([]byte)
	// Replay cache limits; a zero value means the default from constants.
	ParProofLimits      ReplayLimits
	TokenProofLimits    ReplayLimits
	ResourceProofLimits ReplayLimits
	Logger              *slog.Logger
	Hostname            string
}

var (
	ErrUseDpopNonce = errors.New("use_dpop_nonce")
)

func orReplayLimits(l ReplayLimits, max, perNamespace int) ReplayLimits {
	if l == (ReplayLimits{}) {
		return ReplayLimits{Max: max, MaxPerNamespace: perNamespace}
	}
	return l
}

func NewManager(args ManagerArgs) *Manager {
	if args.Logger == nil {
		args.Logger = slog.Default()
	}

	if args.NonceSecret == nil {
		args.Logger.Warn("nonce secret passed to dpop manager was nil. existing sessions may break. consider saving and restoring your nonce.")
	}

	dm := &Manager{
		nonce: NewNonce(NonceArgs{
			RotationInterval: args.NonceRotationInterval,
			Secret:           args.NonceSecret,
			OnSecretCreated:  args.OnNonceSecretCreated,
		}),
		oauthJTIs: NewReplayCache(
			orReplayLimits(args.ParProofLimits, constants.ParProofReplayMax, constants.ParProofReplayPerClient),
			orReplayLimits(args.TokenProofLimits, constants.TokenProofReplayMax, constants.TokenProofReplayPerAccount),
		),
		resourceJTIs: NewReplayCache(
			orReplayLimits(args.ResourceProofLimits, constants.ResourceProofReplayMax, constants.ResourceProofReplayPerAccount),
		),
		logger:   args.Logger,
		hostname: args.Hostname,
		now:      time.Now,
	}
	// The caches read the manager's clock, so tests can move both at once.
	clock := func() time.Time { return dm.now() }
	dm.oauthJTIs.now = clock
	dm.resourceJTIs.now = clock
	return dm
}

// ErrProofReplayed is returned when a DPoP proof's jti was already used.
var ErrProofReplayed = errors.New("dpop proof replay detected")

// ConsumeParProof records the jti of a proof accepted at PAR, against
// clientID's share. Call it once the request has passed client
// authentication and its checks, so rejected requests do not fill the cache.
// It returns ErrProofReplayed for a reused jti and ErrReplayCacheFull when
// the PAR pool or the client's share is full.
func (dm *Manager) ConsumeParProof(p *Proof, clientID string) error {
	return consumeProof(dm.oauthJTIs, parProofPool, clientID, p)
}

// ConsumeTokenProof records the jti of a proof accepted at the token
// endpoint, against the account's (sub's) share. Call it once the code or
// refresh token has been validated, before issuing. A jti used at PAR is
// refused here too.
func (dm *Manager) ConsumeTokenProof(p *Proof, sub string) error {
	return consumeProof(dm.oauthJTIs, tokenProofPool, sub, p)
}

// ConsumeResourceProof records the jti of a resource request's proof, against
// the account's (sub's) share, once the access token has been found and
// bound to the proof's key.
func (dm *Manager) ConsumeResourceProof(p *Proof, sub string) error {
	return consumeProof(dm.resourceJTIs, 0, sub, p)
}

// RecordedProofs returns how many proof jtis are held across all pools.
func (dm *Manager) RecordedProofs() int {
	return dm.oauthJTIs.Len(parProofPool) + dm.oauthJTIs.Len(tokenProofPool) + dm.resourceJTIs.Len(0)
}

func consumeProof(c *ReplayCache, pool int, namespace string, p *Proof) error {
	ttl := constants.DpopReplayTTL
	if !p.acceptedUntil.IsZero() {
		// The extra second covers the boundary.
		ttl = p.acceptedUntil.Sub(c.now()) + time.Second
	}
	unique, err := c.Unique(pool, namespace, p.JTI, ttl)
	if err != nil {
		return err
	}
	if !unique {
		return ErrProofReplayed
	}
	return nil
}

// CheckProof validates the request's DPoP proof, if any. It does not record
// the proof's jti: the caller must call ConsumeParProof, ConsumeTokenProof or
// ConsumeResourceProof once the request is otherwise valid, and before acting
// on it.
func (dm *Manager) CheckProof(reqMethod, reqUrl string, headers http.Header, accessToken *string) (*Proof, error) {
	if reqMethod == "" {
		return nil, errors.New("HTTP method is required")
	}

	if !strings.HasPrefix(reqUrl, "https://") {
		reqUrl = "https://" + dm.hostname + reqUrl
	}

	proof := extractProof(headers)
	if proof == "" {
		return nil, nil
	}

	parser := jwt.NewParser(jwt.WithoutClaimsValidation())
	var token *jwt.Token

	token, _, err := parser.ParseUnverified(proof, jwt.MapClaims{})
	if err != nil {
		return nil, fmt.Errorf("could not parse dpop proof jwt: %w", err)
	}

	typ, _ := token.Header["typ"].(string)
	if typ != "dpop+jwt" {
		return nil, errors.New(`invalid dpop proof jwt: "typ" must be 'dpop+jwt'`)
	}

	dpopJwk, jwkOk := token.Header["jwk"].(map[string]any)
	if !jwkOk {
		return nil, errors.New(`invalid dpop proof jwt: "jwk" is missing in header`)
	}

	jwkb, err := json.Marshal(dpopJwk)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal jwk: %w", err)
	}

	key, err := jwk.ParseKey(jwkb)
	if err != nil {
		return nil, fmt.Errorf("failed to parse jwk: %w", err)
	}

	var pubKey any
	if err := key.Raw(&pubKey); err != nil {
		return nil, fmt.Errorf("failed to get raw public key: %w", err)
	}

	// Skip MapClaims.Valid's zero-leeway time checks and enforce iat/exp/nbf
	// below with DpopClockTolerance, as client_auth.go does for client assertions.
	// Signature and algorithm verification still happen here.
	verifier := jwt.NewParser(
		jwt.WithValidMethods([]string{"ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "EdDSA"}),
		jwt.WithoutClaimsValidation(),
	)
	token, err = verifier.Parse(proof, func(t *jwt.Token) (any, error) {
		alg := t.Header["alg"].(string)

		switch key.KeyType() {
		case jwa.EC:
			if !strings.HasPrefix(alg, "ES") {
				return nil, fmt.Errorf("algorithm %s doesn't match EC key type", alg)
			}
		case jwa.RSA:
			if !strings.HasPrefix(alg, "RS") && !strings.HasPrefix(alg, "PS") {
				return nil, fmt.Errorf("algorithm %s doesn't match RSA key type", alg)
			}
		case jwa.OKP:
			if alg != "EdDSA" {
				return nil, fmt.Errorf("algorithm %s doesn't match OKP key type", alg)
			}
		}

		return pubKey, nil
	})
	if err != nil {
		return nil, fmt.Errorf("could not verify dpop proof jwt: %w", err)
	}

	if !token.Valid {
		return nil, errors.New("dpop proof jwt is invalid")
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, errors.New("no claims in dpop proof jwt")
	}

	iat, iatOk := claims["iat"].(float64)
	if !iatOk {
		return nil, errors.New(`invalid dpop proof jwt: "iat" is missing`)
	}

	// Whole seconds throughout, as the reference compares them.
	now := float64(dm.now().Unix())
	tolerance := constants.DpopClockTolerance.Seconds()
	maxAge := constants.DpopProofMaxAge.Seconds() + tolerance

	if now-iat > maxAge {
		return nil, errors.New(`"iat" claim timestamp check failed (too far in the past)`)
	}

	if iat > now+tolerance {
		return nil, errors.New(`"iat" claim timestamp check failed (it should be in the past)`)
	}

	// DPoP proofs normally carry no exp/nbf, but honour them if present now that
	// the parser no longer checks them.
	if exp, ok := claims["exp"].(float64); ok && exp <= now-tolerance {
		return nil, errors.New(`"exp" claim timestamp check failed`)
	}

	if nbf, ok := claims["nbf"].(float64); ok && nbf > now+tolerance {
		return nil, errors.New(`"nbf" claim timestamp check failed`)
	}

	jti, _ := claims["jti"].(string)
	if jti == "" {
		return nil, errors.New(`invalid dpop proof jwt: "jti" is missing`)
	}

	htm, _ := claims["htm"].(string)
	if htm == "" {
		return nil, errors.New(`invalid dpop proof jwt: "htm" is missing`)
	}

	if htm != reqMethod {
		return nil, errors.New(`invalid dpop proof jwt: "htm" mismatch`)
	}

	htu, _ := claims["htu"].(string)
	if htu == "" {
		return nil, errors.New(`invalid dpop proof jwt: "htu" is missing`)
	}

	parsedHtu, err := helpers.OauthParseHtu(htu)
	if err != nil {
		return nil, errors.New(`invalid dpop proof jwt: "htu" could not be parsed`)
	}

	u, _ := url.Parse(reqUrl)
	if parsedHtu != helpers.OauthNormalizeHtu(u) {
		return nil, fmt.Errorf(`invalid dpop proof jwt: "htu" mismatch. reqUrl: %s, parsed: %s, normalized: %s`, reqUrl, parsedHtu, helpers.OauthNormalizeHtu(u))
	}

	nonce, _ := claims["nonce"].(string)
	if nonce == "" {
		// reference impl checks if self.nonce is not null before returning an error, but we always have a
		// nonce so we do not bother checking
		return nil, ErrUseDpopNonce
	}

	if nonce != "" && !dm.nonce.Check(nonce) {
		// dpop nonce mismatch
		return nil, ErrUseDpopNonce
	}

	ath, _ := claims["ath"].(string)

	if accessToken != nil && *accessToken != "" {
		if ath == "" {
			return nil, errors.New(`invalid dpop proof jwt: "ath" is required with access token`)
		}

		hash := sha256.Sum256([]byte(*accessToken))
		if ath != base64.RawURLEncoding.EncodeToString(hash[:]) {
			return nil, errors.New(`invalid dpop proof jwt: "ath" mismatch`)
		}
	} else if ath != "" {
		return nil, errors.New(`invalid dpop proof jwt: "ath" claim not allowed`)
	}

	thumbBytes, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("failed to calculate thumbprint: %w", err)
	}

	thumb := base64.RawURLEncoding.EncodeToString(thumbBytes)

	return &Proof{
		JTI: jti,
		JKT: thumb,
		HTM: htm,
		HTU: htu,
		// The second after the last whole one in which it passes.
		acceptedUntil: time.Unix(int64(math.Floor(iat+maxAge))+1, 0),
	}, nil
}

func extractProof(headers http.Header) string {
	dpopHeaders := headers.Values("dpop")
	switch len(dpopHeaders) {
	case 0:
		return ""
	case 1:
		return dpopHeaders[0]
	default:
		return ""
	}
}

func (dm *Manager) NextNonce() string {
	return dm.nonce.NextNonce()
}
