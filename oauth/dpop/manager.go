package dpop

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/oautherr"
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
	// Replay cache limits; a zero value means the default from constants.
	ParProofLimits      ReplayLimits
	TokenProofLimits    ReplayLimits
	ResourceProofLimits ReplayLimits
	Logger              *slog.Logger
	Hostname            string
}

// SigningAlgs are the proof signature algorithms to advertise, the reference's
// VERIFY_ALGOS.
var SigningAlgs = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES256K", "ES384", "ES512"}

// ErrUseDpopNonce is wrapped by the error CheckProof returns for a proof
// without a nonce, or with one that is no longer accepted.
var ErrUseDpopNonce = errors.New("use_dpop_nonce")

func useNonce(description string) error {
	return oautherr.New("use_dpop_nonce", description, ErrUseDpopNonce)
}

// ErrNonceRequired asks for a proof with a nonce. It wraps ErrUseDpopNonce.
var ErrNonceRequired = useNonce("Authorization server requires nonce in DPoP proof")

// invalidProof is the 401 the reference gives for a proof it refuses.
func invalidProof(description string, cause error) error {
	return &oautherr.Error{
		Code:            oautherr.InvalidDpopProof,
		Description:     description,
		Status:          http.StatusUnauthorized,
		WWWAuthenticate: WWWAuthenticate(oautherr.InvalidDpopProof, description),
		Cause:           cause,
	}
}

// unverifiable is invalidProof for a proof that fails as a signed JWT. detail
// is the reference's JWT library's message, or "" where that gives none.
func unverifiable(detail string, cause error) error {
	description := "Failed to verify DPoP proof"
	if detail != "" {
		description += ": " + detail
	}
	return invalidProof(description, cause)
}

// WWWAuthenticate is the DPoP challenge of a 401. Like the reference's, it
// leaves out a description holding a double quote rather than escape it.
func WWWAuthenticate(code, description string) string {
	h := fmt.Sprintf(`DPoP algs="%s", error="%s"`, strings.Join(SigningAlgs, " "), code)
	if description != "" && !strings.Contains(description, `"`) {
		h += fmt.Sprintf(`, error_description="%s"`, description)
	}
	return h
}

// ErrInvalidKeyBinding refuses a request that names another key than its proof's.
var ErrInvalidKeyBinding = &oautherr.Error{
	Code:            "invalid_token",
	Description:     "Invalid DPoP key binding",
	Status:          http.StatusUnauthorized,
	WWWAuthenticate: WWWAuthenticate("invalid_token", "Invalid DPoP key binding"),
}

// ErrProofRequired refuses a request that needs a proof and has none.
var ErrProofRequired = invalidProof("DPoP proof required", nil)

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
var ErrProofReplayed = invalidProof("DPoP proof replayed", nil)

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

// CheckProof validates the request's DPoP proof, if any, with the reference's
// checks (dpop-manager.ts checkProof). The reference starts with the signature;
// here it comes last, because anyone can send a proof, and checking a signature
// costs far more than everything else. That shows only in a proof with several
// things wrong, which may be told about another of them. The errors it returns for a bad proof are *oautherr.Error. It does not record the proof's
// jti: the caller must call ConsumeParProof, ConsumeTokenProof or
// ConsumeResourceProof once the request is otherwise valid, and before acting
// on it.
func (dm *Manager) CheckProof(reqMethod, reqUrl string, headers http.Header, accessToken *string) (*Proof, error) {
	if reqMethod == "" {
		return nil, errors.New("HTTP method is required")
	}

	if !strings.HasPrefix(reqUrl, "https://") {
		reqUrl = "https://" + dm.hostname + reqUrl
	}

	values := headers.Values("DPoP")
	if len(values) == 0 {
		return nil, nil
	}
	// Node joins repeated headers like this, so two proofs are not a JWT.
	raw := strings.Join(values, ", ")
	if raw == "" {
		return nil, invalidProof("DPoP header cannot be empty", nil)
	}

	proof, err := parseProofJWT(raw)
	if err != nil {
		return nil, err
	}
	claims := proof.claims

	iat, err := dm.checkTimes(claims)
	if err != nil {
		return nil, err
	}

	nonce, isString := claims["nonce"].(string)
	if _, present := claims["nonce"]; present && !isString {
		return nil, invalidProof(`Invalid DPoP "nonce" type`, nil)
	}

	jti, _ := claims["jti"].(string)
	if jti == "" {
		return nil, invalidProof(`DPoP "jti" missing`, nil)
	}

	htm, _ := claims["htm"].(string)
	if htm != reqMethod {
		return nil, invalidProof(`DPoP "htm" mismatch`, nil)
	}

	htu, _ := claims["htu"].(string)
	if htu == "" {
		return nil, invalidProof(`Invalid DPoP "htu" type`, nil)
	}
	if err := checkHtu(htu, reqUrl); err != nil {
		return nil, err
	}

	if nonce == "" {
		return nil, ErrNonceRequired
	}
	if !dm.nonce.Check(nonce) {
		return nil, useNonce(`DPoP "nonce" mismatch`)
	}

	ath, hasAth := claims["ath"]
	if accessToken != nil && *accessToken != "" {
		hash := sha256.Sum256([]byte(*accessToken))
		if ath != base64.RawURLEncoding.EncodeToString(hash[:]) {
			return nil, invalidProof(`DPoP "ath" mismatch`, nil)
		}
	} else if hasAth {
		return nil, invalidProof(`DPoP "ath" claim not allowed`, nil)
	}

	jkt, err := proof.verify()
	if err != nil {
		return nil, err
	}

	return &Proof{
		JTI: jti,
		JKT: jkt,
		HTM: htm,
		HTU: htu,
		// Ages are whole seconds, so it passes until the next one.
		acceptedUntil: time.Unix(int64(math.Floor(iat+maxProofAge.Seconds()))+1, 0),
	}, nil
}

// maxProofAge is how old an iat may be.
const maxProofAge = constants.DpopProofMaxAge + constants.DpopClockTolerance

// checkTimes checks iat, and exp and nbf if the proof has them, with the
// reference's tolerance, and returns iat. It works in whole seconds, as the
// reference does.
func (dm *Manager) checkTimes(claims map[string]any) (iat float64, err error) {
	now := float64(dm.now().Unix())
	tolerance := constants.DpopClockTolerance.Seconds()

	if _, ok := claims["iat"]; !ok {
		return 0, unverifiable(`missing required "iat" claim`, nil)
	}
	iat, ok := claims["iat"].(float64)
	if !ok {
		return 0, unverifiable(`"iat" claim must be a number`, nil)
	}
	if v, ok := claims["nbf"]; ok {
		nbf, ok := v.(float64)
		if !ok {
			return 0, unverifiable(`"nbf" claim must be a number`, nil)
		}
		if nbf > now+tolerance {
			return 0, unverifiable(`"nbf" claim timestamp check failed`, nil)
		}
	}
	if v, ok := claims["exp"]; ok {
		exp, ok := v.(float64)
		if !ok {
			return 0, unverifiable(`"exp" claim must be a number`, nil)
		}
		if exp <= now-tolerance {
			return 0, unverifiable(`"exp" claim timestamp check failed`, nil)
		}
	}
	if now-iat > maxProofAge.Seconds() {
		return 0, unverifiable(`"iat" claim timestamp check failed (too far in the past)`, nil)
	}
	if iat > now+tolerance {
		return 0, unverifiable(`"iat" claim timestamp check failed (it should be in the past)`, nil)
	}
	return iat, nil
}

func (dm *Manager) NextNonce() string {
	return dm.nonce.NextNonce()
}
