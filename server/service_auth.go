package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/haileyok/cocoon/space"
	"github.com/jcalabro/atmos"
	atcrypto "github.com/jcalabro/atmos/crypto"
	"github.com/labstack/echo/v4"
	"gorm.io/gorm"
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

// optionalServiceToken returns the token of a request that may carry a service
// token, or "" if it has no Authorization header. Any other kind of header is
// refused even where none is needed, as in the reference.
func optionalServiceToken(e echo.Context) (string, error) {
	scheme, token, err := parseAuthorization(e.Request())
	if err != nil {
		return "", err
	}
	setAuthHeaders(e)
	switch {
	case scheme != "" && scheme != schemeBearer:
		return "", errServiceAuth("", "Invalid authorization header")
	case scheme == schemeBearer && token == "":
		return "", errServiceAuth("MissingJwt", "missing jwt")
	}
	return token, nil
}

// validateServiceAuth verifies an inbound service-auth JWT for the method nsid
// against the issuer's #atproto signing key and returns the issuer. As in the
// reference PDS, the header alg must be the one for that key's curve (ES256 for
// P-256, ES256K for secp256k1), so either curve is accepted but neither can
// stand in for the other. Its errors are the reference's 401s, for xrpc.Write.
//
// Everything that can be checked from the token alone is checked before the
// issuer's DID document is resolved, so a token that fails those checks never
// makes this PDS fetch a DID document. (The reference checks aud last.) A token
// that passes them but carries a bad signature is still resolved, as in the
// reference: only the signature can tell.
func (s *Server) validateServiceAuth(ctx context.Context, rawToken string, nsid string) (string, error) {
	t, err := s.parseAccountServiceToken(strings.TrimSpace(rawToken), nsid)
	if err != nil {
		return "", err
	}
	if err := s.verifyServiceAuthSignature(ctx, t); err != nil {
		return "", err
	}
	return t.iss, nil
}

// authenticateService authenticates a request by a service token that one of
// this PDS's accounts made for it. Only serviceTokenMethods take one.
func (s *Server) authenticateService(e echo.Context, next echo.HandlerFunc, token string) error {
	ctx := e.Request().Context()
	// Go by the method actually routed to, not the raw URL: its query string
	// could otherwise supply the "method".
	method, ok := xrpcMethod(e)
	if !ok || !serviceTokenMethods[method] {
		// The reference takes it for a session token of its own there.
		return xrpc.InvalidToken(e, "Token could not be verified")
	}
	t, err := s.parseAccountServiceToken(token, method)
	if err != nil {
		return xrpc.Write(e, err)
	}
	// iss is unverified until the signature check below, so an unknown one is
	// an authentication failure, not a server error.
	repo, err := s.getRepoActorByDid(ctx, t.iss)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return xrpc.Fail(e, http.StatusUnauthorized, "BadJwtIss", "jwt iss is not an account on this PDS")
	} else if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("looking up the issuer of a service token: %w", err))
	}
	// The tokens this PDS makes for an account are signed with the key it
	// holds, so most need no DID document. The document counts for an account
	// that has moved here and still names its old PDS's key.
	key, err := atcrypto.ParsePrivateK256(repo.SigningKey)
	if err != nil {
		return xrpc.InternalError(e, fmt.Errorf("loading the signing key of %s: %w", t.iss, err))
	}
	if verifyServiceAuthWithKey(key.PublicKey(), t.alg, t.input, t.sig) != nil {
		if err := s.verifyServiceAuthSignature(ctx, t); err != nil {
			return xrpc.Write(e, err)
		}
	}
	e.Set("repo", repo)
	e.Set("did", t.iss)
	e.Set("token", token)
	e.Set("credentialKind", credentialService)
	// The credential is valid by now, so an error from here on is the
	// handler's own. Return it as is so echo logs and reports it.
	return next(e)
}

// errServiceAuth is the reference's AuthRequiredError. Its name is
// AuthenticationRequired where the reference gives none.
func errServiceAuth(name, message string) error {
	return xrpc.NewError(http.StatusUnauthorized, name, message)
}

// serviceToken is a service-auth JWT whose claims are in order and whose
// signature is yet to be checked.
type serviceToken struct {
	iss, aud   string // iss may name a service of the DID, as in did:web:x#y
	alg        string
	input, sig []byte
}

// parseServiceToken checks what can be checked of a service token for the
// method lxm on its own, in the order of the reference's verifyJwt
// (xrpc-server/src/auth.ts). The audience is left to the caller. So is whether
// to trust the issuer, which comes before checkSignatureForm.
func parseServiceToken(raw, lxm string) (*serviceToken, error) {
	malformed := errServiceAuth("BadJwt", "poorly formatted jwt")
	read, ok := decodeToken(raw)
	if !ok {
		return nil, malformed
	}
	header, claims := read.header, read.claims
	alg, ok := header["alg"].(string)
	if !ok {
		return nil, malformed
	}
	if err := validateServiceAuthTyp(header, claims); err != nil {
		return nil, err
	}
	if err := validateServiceAuthClaims(claims, lxm); err != nil {
		return nil, err
	}
	i := strings.LastIndexByte(raw, '.')
	sig, err := jwt.DecodeSegment(raw[i+1:])
	if err != nil {
		sig = nil // for checkSignatureForm
	}
	return &serviceToken{iss: claims["iss"].(string), aud: claims["aud"].(string), alg: alg, input: []byte(raw[:i]), sig: sig}, nil
}

// parseAccountServiceToken is parseServiceToken for a token that an account
// made for this PDS. Without the aud check, a token a user minted for another
// service could be replayed here.
func (s *Server) parseAccountServiceToken(raw, lxm string) (*serviceToken, error) {
	t, err := parseServiceToken(raw, lxm)
	if err != nil {
		return nil, err
	}
	if strings.Contains(t.iss, "#") {
		return nil, errBadIssuer
	}
	if t.aud != s.config.Did {
		return nil, errServiceAuth("BadJwtAudience", "jwt audience does not match service did")
	}
	return t, t.checkSignatureForm()
}

// checkSignatureForm refuses a signature that no issuer's key can have made. The
// signature check pins alg to the curve of the issuer's key; this keeps "none",
// HS256 and the like from causing a fetch.
func (t *serviceToken) checkSignatureForm() error {
	if t.sig == nil || t.alg != "ES256" && t.alg != "ES256K" {
		return errServiceAuth("BadJwtSignature", "could not verify jwt signature")
	}
	return nil
}

// validateServiceAuthTyp refuses the JWT types the reference PDS refuses for
// service auth: OAuth access tokens, its refresh tokens and DPoP proofs. Space
// tokens are refused too, as the session middleware refuses them.
func validateServiceAuthTyp(header, claims map[string]any) error {
	typ, _ := header["typ"].(string)
	if typ == "" || typ == "JWT" {
		typ = sessionTokenType(claims)
	}
	switch {
	case typ == "at+jwt", typ == "refresh+jwt", typ == "dpop+jwt", space.IsTokenTyp(typ):
		return errServiceAuth("BadJwtType", fmt.Sprintf(`Invalid jwt type "%s"`, typ))
	}
	return nil
}

// sessionTokenType is the type the reference gives session tokens, for a token
// with the claims of one, and "" for any other. Cocoon's own have no such type
// in the header. They name an account in sub and, unlike a service token, no
// issuer.
func sessionTokenType(claims map[string]any) string {
	switch {
	case claims["iss"] != nil || claims["sub"] == nil:
		return ""
	case claims["scope"] == refreshScope:
		return "refresh+jwt"
	}
	return "at+jwt"
}

// verifyServiceAuthSignature resolves the issuer and verifies the token's
// signature with its #atproto key. As in the reference, a signature that fails
// against the cached key is tried once more against a freshly fetched one, in
// case the issuer rotated its key; serviceAuthRefresh bounds how often that
// refetch happens.
func (s *Server) verifyServiceAuthSignature(ctx context.Context, t *serviceToken) error {
	pub, err := s.serviceAuthKey(ctx, t.iss, false)
	if err != nil {
		return err
	}
	mismatch := verifyServiceAuthWithKey(pub, t.alg, t.input, t.sig)
	if mismatch == nil || !s.serviceAuthRefresh.take(t.iss, time.Now()) {
		return mismatch
	}
	fresh, err := s.serviceAuthKey(ctx, t.iss, true)
	if err != nil {
		return err
	}
	if fresh.Equal(pub) {
		return mismatch
	}
	return verifyServiceAuthWithKey(fresh, t.alg, t.input, t.sig)
}

// serviceAuthKey resolves did's #atproto key, bypassing the identity cache
// when fresh is set.
func (s *Server) serviceAuthKey(ctx context.Context, did string, fresh bool) (atcrypto.PublicKey, error) {
	if fresh {
		ctx = context.WithValue(ctx, "skip-cache", true)
	}
	didDoc, err := s.passport.FetchDoc(ctx, did)
	if noDidDoc(did, err) {
		return nil, xrpc.NewError(http.StatusUnauthorized, "", "could not resolve iss did").Wrap(err)
	} else if err != nil {
		// Not the token's fault, as far as anyone can tell: a 500, so that
		// the caller tries again.
		return nil, fmt.Errorf("resolving the issuer of a service token: %w", err)
	}
	pub, err := identity.AtprotoSigningKey(did, didDoc.VerificationMethods)
	if err != nil {
		return nil, xrpc.NewError(http.StatusUnauthorized, "", "missing or bad key in did doc").Wrap(err)
	}
	return pub, nil
}

// noDidDoc reports whether err, from fetching did's document, means that there
// is none, rather than that it could not be fetched just now. As in the
// reference, any answer but a 200 from a did:web host means that.
func noDidDoc(did string, err error) bool {
	var status *identity.FetchStatusError
	if errors.As(err, &status) {
		return status.StatusCode == http.StatusNotFound || status.StatusCode == http.StatusGone || strings.HasPrefix(did, "did:web:")
	}
	var mismatch *identity.DidDocIdMismatchError
	return errors.As(err, &mismatch)
}

// verifyServiceAuthWithKey requires alg to be the one for pub's curve, then
// verifies sig. Lenient: service-auth JWTs may carry high-S signatures. Its
// errors are the reference's.
func verifyServiceAuthWithKey(pub atcrypto.PublicKey, alg string, input, sig []byte) error {
	if keyAlg, err := space.JWTAlg(pub); err != nil || alg != keyAlg {
		return errServiceAuth("BadJwtSignature", "could not verify jwt signature")
	}
	if pub.HashAndVerifyLenient(input, sig) != nil {
		return errServiceAuth("BadJwtSignature", "jwt signature does not match jwt issuer")
	}
	return nil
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
// has not expired and is scoped to the expected lexicon method (lxm).
//
// Like the reference, it doesn't look at iat and nbf: with no leeway they would
// refuse tokens from an issuer whose clock runs slightly ahead.
func validateServiceAuthClaims(claims map[string]any, expectedLxm string) error {
	iss, issOK := claims["iss"].(string)
	_, audOK := claims["aud"].(string)
	exp, expOK := claims["exp"].(float64)
	lxm, lxmOK := claims["lxm"].(string)
	_, nonceOK := claims["nonce"].(string)
	if !issOK || !audOK || !expOK || !lxmOK && claims["lxm"] != nil || !nonceOK && claims["nonce"] != nil {
		return errServiceAuth("BadJwt", "poorly formatted jwt")
	}
	if float64(time.Now().UnixMilli())/1000 > exp {
		return errServiceAuth("JwtExpired", "jwt expired")
	}
	if lxm != expectedLxm {
		problem := "bad"
		if !lxmOK {
			problem = "missing"
		}
		return errServiceAuth("BadJwtLexiconMethod", problem+` jwt lexicon method ("lxm"). must match: `+expectedLxm)
	}
	did, service, named := strings.Cut(iss, "#")
	if named && (service == "" || strings.Contains(service, "#")) {
		return errBadIssuer
	}
	return validServiceAuthIssuer(did)
}

var errBadIssuer = errServiceAuth("BadJwtIss", "jwt iss is not a valid did")

// validServiceAuthIssuer checks that did is a DID and, for did:plc and
// did:web, that it is lowercase. The atproto DID spec says DIDs are
// case-sensitive and implementations should reject invalid casing, even
// though these methods could safely be lowercased. Without this, each case
// variant of one did:web host would be its own issuer here: its own
// identity cache entry, so its own fetch of that host's document, and its
// own refetch allowance in serviceAuthRefresh.
func validServiceAuthIssuer(did string) error {
	if _, err := atmos.ParseDID(did); err != nil {
		return errBadIssuer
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
			return errServiceAuth("BadJwtIss", "jwt iss must be lowercase: "+did)
		}
	}
	return nil
}
