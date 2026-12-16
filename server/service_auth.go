package server

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/space"
	"github.com/jcalabro/atmos"
	atcrypto "github.com/jcalabro/atmos/crypto"
)

type ES256KSigningMethod struct {
	alg string
}

func (m *ES256KSigningMethod) Alg() string {
	return m.alg
}

func (m *ES256KSigningMethod) Verify(signingString string, signature string, key interface{}) error {
	signatureBytes, err := jwt.DecodeSegment(signature)
	if err != nil {
		return err
	}
	// ES256K is secp256k1 only. Accepting any atcrypto key here would let a
	// jwt.Parse caller verify a P-256 signature under an "ES256K" header,
	// which is the alg confusion validateServiceAuth pins against.
	pub, ok := key.(*atcrypto.K256PublicKey)
	if !ok {
		return fmt.Errorf("unsupported service-auth key type %T: ES256K needs a secp256k1 public key", key)
	}
	// Lenient: service-auth JWTs may carry high-S signatures.
	return pub.HashAndVerifyLenient([]byte(signingString), signatureBytes)
}

func (m *ES256KSigningMethod) Sign(signingString string, key interface{}) (string, error) {
	return "", fmt.Errorf("unimplemented")
}

func init() {
	ES256K := ES256KSigningMethod{alg: "ES256K"}
	jwt.RegisterSigningMethod(ES256K.Alg(), func() jwt.SigningMethod {
		return &ES256K
	})
}

// validateServiceAuth verifies an inbound service-auth JWT against the
// issuer's #atproto signing key. As in the reference PDS, the header alg must
// be the one for that key's curve (ES256 for P-256, ES256K for secp256k1), so
// either curve is accepted but neither can stand in for the other.
//
// Everything that can be checked from the token alone (typ, alg, iss, exp, aud,
// lxm) is checked before the issuer's DID document is resolved, so a token
// that fails those checks never makes this PDS fetch a DID document. A token
// that passes them but carries a bad signature is still resolved, as in the
// reference: only the signature can tell.
func (s *Server) validateServiceAuth(ctx context.Context, rawToken string, nsid string) (string, error) {
	token := strings.TrimSpace(rawToken)

	parsedToken, parts, err := new(jwt.Parser).ParseUnverified(token, jwt.MapClaims{})
	if err != nil {
		return "", fmt.Errorf("invalid token: %s", err)
	}
	if err := validateServiceAuthTyp(parsedToken.Header); err != nil {
		return "", err
	}
	// The signature check pins alg to the issuer key's curve; refusing every
	// other alg here keeps "none", HS256 and the like from causing a fetch.
	if alg, _ := parsedToken.Header["alg"].(string); alg != "ES256" && alg != "ES256K" {
		return "", fmt.Errorf("invalid jwt alg %q", parsedToken.Header["alg"])
	}
	claims := parsedToken.Claims.(jwt.MapClaims)
	// Like the reference, iat and nbf are not checked: with no leeway they
	// would refuse tokens from an issuer whose clock runs slightly ahead.
	if err := validateServiceAuthClaims(claims, s.config.Did, nsid); err != nil {
		return "", err
	}
	iss := claims["iss"].(string)
	if err := s.verifyServiceAuthSignature(ctx, iss, parsedToken, parts); err != nil {
		return "", fmt.Errorf("invalid token: %s", err)
	}
	return iss, nil
}

// validateServiceAuthTyp refuses the JWT types the reference PDS refuses for
// service auth: OAuth access tokens, its refresh tokens and DPoP proofs. Space
// tokens are refused too, as the legacy session middleware refuses them.
func validateServiceAuthTyp(header map[string]any) error {
	typ, _ := header["typ"].(string)
	switch {
	case typ == "at+jwt", typ == "refresh+jwt", typ == "dpop+jwt", space.IsTokenTyp(typ):
		return fmt.Errorf("invalid jwt type %q", typ)
	}
	return nil
}

// verifyServiceAuthSignature resolves iss, which validateServiceAuthClaims has
// already checked is a DID, and verifies the token's signature with its
// #atproto key. As in the reference, a signature that fails against the cached
// key is tried once more against a freshly fetched one, in case the issuer
// rotated its key; serviceAuthRefresh bounds how often that refetch happens.
func (s *Server) verifyServiceAuthSignature(ctx context.Context, iss string, token *jwt.Token, parts []string) error {
	sig, err := jwt.DecodeSegment(parts[2])
	if err != nil {
		return err
	}
	input := []byte(parts[0] + "." + parts[1])
	alg, _ := token.Header["alg"].(string)
	pub, err := s.serviceAuthKey(ctx, iss, false)
	if err != nil {
		return err
	}
	err = verifyServiceAuthWithKey(pub, alg, input, sig)
	if err == nil || !s.serviceAuthRefresh.take(iss, time.Now()) {
		return err
	}
	fresh, ferr := s.serviceAuthKey(ctx, iss, true)
	if ferr != nil {
		return ferr
	}
	if fresh.Equal(pub) {
		return err
	}
	return verifyServiceAuthWithKey(fresh, alg, input, sig)
}

// serviceAuthKey resolves did's #atproto key, bypassing the identity cache
// when fresh is set.
func (s *Server) serviceAuthKey(ctx context.Context, did string, fresh bool) (atcrypto.PublicKey, error) {
	if fresh {
		ctx = context.WithValue(ctx, "skip-cache", true)
	}
	didDoc, err := s.passport.FetchDoc(ctx, did)
	if err != nil {
		return nil, fmt.Errorf("unable to resolve did %s: %s", did, err)
	}
	pub, err := identity.AtprotoSigningKey(did, didDoc.VerificationMethods)
	if err != nil {
		return nil, fmt.Errorf("signing key not found for did %s: %s", did, err)
	}
	return pub, nil
}

// verifyServiceAuthWithKey requires alg to be the one for pub's curve, then
// verifies sig. Lenient: service-auth JWTs may carry high-S signatures.
func verifyServiceAuthWithKey(pub atcrypto.PublicKey, alg string, input, sig []byte) error {
	keyAlg, err := space.JWTAlg(pub)
	if err != nil {
		return err
	}
	if alg != keyAlg {
		return fmt.Errorf("jwt alg %q does not match the issuer's %s key", alg, keyAlg)
	}
	return pub.HashAndVerifyLenient(input, sig)
}

const (
	// serviceAuthRefreshInterval is how long after a forced refetch of an
	// issuer's DID document another one is refused for that issuer.
	serviceAuthRefreshInterval = 30 * time.Second
	// serviceAuthRefreshMax caps the issuers tracked at once. When full, no
	// forced refetch happens until entries age out: the retry is a courtesy
	// for key rotation, so refusing it fails closed.
	serviceAuthRefreshMax = 10000
)

// refreshLimiter allows one forced DID document refetch per issuer per
// serviceAuthRefreshInterval. The reference refetches on every failed
// signature; without a bound, a flood of badly signed tokens naming one
// issuer would each cost a live fetch instead of a cache hit.
//
// Entries are also kept in a queue in the order they were taken, so expired
// ones are dropped from its front: each call does work in proportion to what
// it prunes, not to how many issuers are tracked.
type refreshLimiter struct {
	mu    sync.Mutex
	last  map[string]time.Time
	queue []refreshEntry
	head  int
	// examined counts queue entries looked at while pruning, for tests.
	examined int
}

type refreshEntry struct {
	did string
	at  time.Time
}

// take reports whether did may be refetched now, and records it if so.
func (l *refreshLimiter) take(did string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.last == nil {
		l.last = map[string]time.Time{}
	}
	// Entries are queued in the order taken, so the expired ones are at the
	// front. A clock that steps back only leaves entries queued longer, which
	// refuses more refetches, never fewer.
	for l.head < len(l.queue) {
		l.examined++
		e := l.queue[l.head]
		if now.Sub(e.at) < serviceAuthRefreshInterval {
			break
		}
		if t, ok := l.last[e.did]; ok && t.Equal(e.at) {
			delete(l.last, e.did)
		}
		l.queue[l.head] = refreshEntry{}
		l.head++
	}
	if l.head > 0 && l.head*2 >= len(l.queue) {
		l.queue = append(l.queue[:0], l.queue[l.head:]...)
		l.head = 0
	}
	if _, ok := l.last[did]; ok {
		return false
	}
	if len(l.last) >= serviceAuthRefreshMax {
		return false
	}
	l.last[did] = now
	l.queue = append(l.queue, refreshEntry{did: did, at: now})
	return true
}

// validateServiceAuthClaims enforces that a service-auth JWT has a DID issuer,
// has not expired, is addressed to this PDS (aud) and is scoped to the
// expected lexicon method (lxm). Without the aud check a token a user minted
// for another service could be replayed here.
func validateServiceAuthClaims(claims jwt.MapClaims, expectedAud, expectedLxm string) error {
	iss, ok := claims["iss"].(string)
	if !ok {
		return fmt.Errorf("poorly formatted jwt: missing iss")
	}
	if err := validServiceAuthIssuer(iss); err != nil {
		return err
	}
	// As in the reference PDS, exp is required and compared with now directly.
	// MapClaims.Valid is not enough: it treats an exp of 0 as no exp at all.
	exp, ok := claims["exp"].(float64)
	if !ok || exp <= 0 {
		return fmt.Errorf("poorly formatted jwt: missing exp")
	}
	if float64(time.Now().UnixMilli())/1000 > exp {
		return fmt.Errorf("jwt expired")
	}
	if lxm, _ := claims["lxm"].(string); lxm != expectedLxm {
		return fmt.Errorf("bad jwt lexicon method (\"lxm\"). must match: %s", expectedLxm)
	}
	if aud, _ := claims["aud"].(string); aud != expectedAud {
		return fmt.Errorf("bad jwt audience (\"aud\"). must match: %s", expectedAud)
	}
	return nil
}

// validServiceAuthIssuer checks that did is a DID and, for did:plc and
// did:web, that it is lowercase. The atproto DID spec says DIDs are
// case-sensitive and implementations should reject invalid casing, even
// though these methods could safely be lowercased. Without this, each case
// variant of one did:web host would be its own issuer here: its own
// identity cache entry, so its own fetch of that host's document, and its
// own refetch allowance in serviceAuthRefresh.
func validServiceAuthIssuer(did string) error {
	if _, err := atmos.ParseDID(did); err != nil {
		return fmt.Errorf("jwt iss is not a valid did")
	}
	id, ok := strings.CutPrefix(did, "did:web:")
	if !ok {
		id, ok = strings.CutPrefix(did, "did:plc:")
	}
	if !ok {
		return nil
	}
	for i := 0; i < len(id); i++ {
		switch c := id[i]; {
		case c == '%':
			// A percent escape (did:web:localhost%3A1234) keeps its case.
			i += 2
		case 'A' <= c && c <= 'Z':
			return fmt.Errorf("jwt iss must be lowercase: %s", did)
		}
	}
	return nil
}
