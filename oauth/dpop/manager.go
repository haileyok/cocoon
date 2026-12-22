package dpop

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/jws"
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
	NonceRotationInterval time.Duration
	// ProofMemory is how many bytes the proofs that are remembered may take
	// in all; 0 means constants.ProofMemoryDefault. Nothing is taken before it is
	// needed.
	ProofMemory int
	// Replay cache limits; a zero value means a part of ProofMemory, and the
	// share from constants.
	ParProofLimits      ReplayLimits
	TokenProofLimits    ReplayLimits
	ResourceProofLimits ReplayLimits
	Logger              *slog.Logger
	Hostname            string
}

// ErrUseDpopNonce is wrapped by the error CheckProof returns for a proof
// without a nonce, or with one that is no longer accepted.
var ErrUseDpopNonce = errors.New("use_dpop_nonce")

func useNonce(description string) error {
	return oautherr.New("use_dpop_nonce", description, ErrUseDpopNonce)
}

// ErrNonceRequired asks for a proof with a nonce. It wraps ErrUseDpopNonce.
var ErrNonceRequired = useNonce("Authorization server requires nonce in DPoP proof")

var errNonceMismatch = useNonce(`DPoP "nonce" mismatch`)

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
	h := fmt.Sprintf(`DPoP algs="%s", error="%s"`, strings.Join(jws.Algs, " "), code)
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

func proofPool(name string, l, def ReplayLimits) ReplayPool {
	if l == (ReplayLimits{}) {
		l = def
	}
	return ReplayPool{Name: name, ReplayLimits: l}
}

func NewManager(args ManagerArgs) *Manager {
	if args.Logger == nil {
		args.Logger = slog.Default()
	}

	memory := args.ProofMemory
	if memory == 0 {
		memory = constants.ProofMemoryDefault
	}
	// With a secret of its own. The proofs that were used are only known in
	// memory, so a nonce from before the start mustn't be accepted. A client that has
	// one is told the next, as for any that is too old.
	nonce := NewNonce(NonceArgs{RotationInterval: args.NonceRotationInterval})
	return &Manager{
		nonce: nonce,
		oauthJTIs: NewReplayCache(nonce.oldest, args.Logger,
			proofPool("DPoP proofs at PAR", args.ParProofLimits, ReplayLimits{Bytes: memory / 8, FreeShare: constants.ReplayClientShare}),
			proofPool("DPoP proofs of token requests", args.TokenProofLimits, ReplayLimits{Bytes: memory / 4, FreeShare: constants.ReplayAccountShare, MaxPerNamespace: constants.TokenProofReplayPerAccount}),
		),
		resourceJTIs: NewReplayCache(nonce.oldest, args.Logger,
			proofPool("DPoP proofs of requests", args.ResourceProofLimits, ReplayLimits{Bytes: memory / 8 * 5, FreeShare: constants.ReplayAccountShare, MaxPerNamespace: constants.ResourceProofReplayPerAccount}),
		),
		logger:   args.Logger,
		hostname: args.Hostname,
		now:      time.Now,
	}
}

// ErrProofReplayed is returned when a DPoP proof's jti was already used.
var ErrProofReplayed = invalidProof("DPoP proof replayed", nil)

// ConsumeParProof records the jti of a proof accepted at PAR, against
// clientID's share. Call it once the request has passed client
// authentication and its checks, so rejected requests do not fill the cache.
// It returns ErrProofReplayed for a reused jti, ErrReplayCacheFull when the PAR
// pool or the client's share is full, and an error that wraps ErrUseDpopNonce when
// the proof's nonce has stopped being accepted since the check.
func (dm *Manager) ConsumeParProof(p *Proof, clientID string) error {
	return dm.consumeProof(dm.oauthJTIs, parProofPool, clientID, p)
}

// ConsumeTokenProof records the jti of a proof accepted at the token
// endpoint, against the account's (sub's) share. Call it once the code or
// refresh token has been validated, before issuing. A jti used at PAR is
// refused here too.
func (dm *Manager) ConsumeTokenProof(p *Proof, sub string) error {
	return dm.consumeProof(dm.oauthJTIs, tokenProofPool, sub, p)
}

// ConsumeResourceProof records the jti of a resource request's proof, against
// the account's (sub's) share, once the access token has been found and
// bound to the proof's key.
func (dm *Manager) ConsumeResourceProof(p *Proof, sub string) error {
	return dm.consumeProof(dm.resourceJTIs, 0, sub, p)
}

// RecordedProofs returns how many proof jtis are held across all pools.
func (dm *Manager) RecordedProofs() int {
	return dm.oauthJTIs.Len(parProofPool) + dm.oauthJTIs.Len(tokenProofPool) + dm.resourceJTIs.Len(0)
}

func (dm *Manager) consumeProof(c *ReplayCache, pool int, namespace string, p *Proof) error {
	gen := p.nonceGen
	if gen == 0 {
		gen = dm.nonce.oldest() + 2 // the newest
	}
	unique, err := c.Unique(pool, namespace, p.JTI, gen)
	if errors.Is(err, ErrCredentialEnded) {
		return errNonceMismatch
	}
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

	if err := dm.checkTimes(claims); err != nil {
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
	gen, ok := dm.nonce.Check(nonce)
	if !ok {
		return nil, errNonceMismatch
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
		JTI:      jti,
		JKT:      jkt,
		HTM:      htm,
		HTU:      htu,
		nonceGen: gen,
	}, nil
}

// maxProofAge is how old an iat may be.
const maxProofAge = constants.DpopProofMaxAge + constants.DpopClockTolerance

// checkTimes checks iat, and exp and nbf if the proof has them, with the
// reference's tolerance. It works in whole seconds, as the reference does.
func (dm *Manager) checkTimes(claims map[string]any) error {
	now := float64(dm.now().Unix())
	tolerance := constants.DpopClockTolerance.Seconds()

	if _, ok := claims["iat"]; !ok {
		return unverifiable(`missing required "iat" claim`, nil)
	}
	iat, ok := claims["iat"].(float64)
	if !ok {
		return unverifiable(`"iat" claim must be a number`, nil)
	}
	if v, ok := claims["nbf"]; ok {
		nbf, ok := v.(float64)
		if !ok {
			return unverifiable(`"nbf" claim must be a number`, nil)
		}
		if nbf > now+tolerance {
			return unverifiable(`"nbf" claim timestamp check failed`, nil)
		}
	}
	if v, ok := claims["exp"]; ok {
		exp, ok := v.(float64)
		if !ok {
			return unverifiable(`"exp" claim must be a number`, nil)
		}
		if exp <= now-tolerance {
			return unverifiable(`"exp" claim timestamp check failed`, nil)
		}
	}
	if now-iat > maxProofAge.Seconds() {
		return unverifiable(`"iat" claim timestamp check failed (too far in the past)`, nil)
	}
	if iat > now+tolerance {
		return unverifiable(`"iat" claim timestamp check failed (it should be in the past)`, nil)
	}
	return nil
}

func (dm *Manager) NextNonce() string {
	return dm.nonce.NextNonce()
}
