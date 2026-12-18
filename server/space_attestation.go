package server

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/haileyok/cocoon/internal/outbound"
	"github.com/haileyok/cocoon/internal/untrusted"
	"github.com/haileyok/cocoon/space"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
)

// verifyClientAttestation establishes which app asks for a credential,
// following the reference's ClientAttestationVerifier: resolve the client_id
// to its client metadata, take the JWKS it publishes (inline or by uri),
// check the signature against the key the attestation names, then consume
// its jti. It returns the verified client_id.
func (s *Server) verifyClientAttestation(ctx context.Context, attestation, expectedAud string) (string, error) {
	invalid := func(format string, args ...any) error {
		// What the app publishes is in some of them, and can be of any length.
		return errInvalid("InvalidClientAttestation", "%s", untrusted.ShortText(fmt.Sprintf(format, args...), 4000))
	}
	parsed, err := space.ParseSpaceToken(space.TokenClientAttestation, attestation)
	if err != nil {
		return "", invalid("Malformed client attestation: %v", err)
	}
	clientID := parsed.Payload.Iss
	if !isURI(clientID) {
		return "", invalid("Client attestation issuer is not a client_id: %s", clientID)
	}

	clients := s.attestationClients.init()
	client, err := cachedClientDocument(ctx, s.fetchClientMetadata, clients.metadata, clientID, parseAttestingClient)
	if limited := tooManyFetches(err); limited != nil {
		return "", limited
	} else if err != nil {
		return "", invalid("Could not resolve client metadata for %q", clientID)
	}
	keys := client.keys
	if keys == nil {
		if client.jwksURI == "" {
			return "", invalid("Client %q publishes no keys to verify an attestation against", clientID)
		}
		keys, err = cachedClientDocument(ctx, s.fetchClientJWKS, clients.jwks, client.jwksURI, parseAttestationKeys)
		if limited := tooManyFetches(err); limited != nil {
			return "", limited
		} else if err != nil {
			return "", invalid("Could not resolve client JWKS from %q", client.jwksURI)
		}
	}

	if err := verifyAttestationJWT(attestation, keys, parsed, expectedAud, time.Now()); err != nil {
		s.logger.Warn("client attestation refused", "client", logText(clientID), "error", err)
		return "", invalid("Invalid client attestation for %q", clientID)
	}
	// The signature is verified before the jti is consumed.
	unique, err := s.useSpaceTokenOnce(ctx, "attestation", clientID, parsed.Payload.Jti, parsed.Payload.Exp)
	if err != nil {
		return "", err
	}
	if !unique {
		return "", invalid("Client attestation for %q has already been used", clientID)
	}
	return clientID, nil
}

// attestationClients caches what apps publish about their keys, by the URL of
// the document, and holds the client that fetches it.
type attestationClients struct {
	once     sync.Once
	http     *http.Client
	metadata *untrusted.Cache[[]byte]
	jwks     *untrusted.Cache[[]byte]
}

// The reference's cache sizes and lifetime. An app that changes its keys has to
// publish the new one this long before it uses it.
const (
	attestationCacheSize = 500
	attestationCacheTTL  = time.Hour
)

func (c *attestationClients) init() *attestationClients {
	c.once.Do(func() {
		c.http = outbound.WrapClient(httpsOnlyClient(helpers.NewSafeFetchClient()), outbound.ServiceSpaceClientMetadata)
		// Real documents have a few KB. One that isn't kept is fetched each time.
		limits := untrusted.Limits{Entries: attestationCacheSize, Bytes: 16 << 20, EntryBytes: 128 << 10}
		c.metadata = untrusted.NewCache[[]byte](limits)
		c.jwks = untrusted.NewCache[[]byte](limits)
	})
	return c
}

// cachedClientDocument returns a parsed document an app publishes, fetching it
// if it isn't cached. Only what could be fetched and read is cached, and as text,
// as how much memory a parsed key takes can't be told.
func cachedClientDocument[T any](ctx context.Context, fetch func(context.Context, string) ([]byte, error), c *untrusted.Cache[[]byte], u string, parse func([]byte) (T, error)) (doc T, err error) {
	raw, cached := c.Get(u)
	if !cached {
		if err = untrusted.MayFetch(ctx); err != nil {
			return doc, err
		}
		if raw, err = fetch(ctx, u); err != nil {
			return doc, err
		}
	}
	err = untrusted.Decode(ctx, len(raw), func() (err error) { doc, err = parse(raw); return err })
	if err == nil && !cached {
		c.Put(u, slices.Clone(raw), len(raw), attestationCacheTTL)
	}
	return doc, err
}

// attestingClient is what client metadata says about an app's keys: the ones it
// publishes inline, which is nil if it publishes none, or where they are.
type attestingClient struct {
	keys    []attestationKey
	jwksURI string
}

// parseAttestingClient reads client metadata. It refuses a document that is not
// an OAuth client's: one with a field of the wrong type, or no valid redirect
// URI. It leaves out the reference's checks of fields that only list known
// values, such as grant_types, as they say nothing about the app's keys.
func parseAttestingClient(raw []byte) (*attestingClient, error) {
	var m struct {
		RedirectURIs    []string        `json:"redirect_uris"`
		ResponseTypes   []string        `json:"response_types"`
		GrantTypes      []string        `json:"grant_types"`
		Contacts        []string        `json:"contacts"`
		ClientID        *string         `json:"client_id"`
		ClientName      string          `json:"client_name"`
		ClientURI       string          `json:"client_uri"`
		Scope           string          `json:"scope"`
		ApplicationType string          `json:"application_type"`
		SubjectType     string          `json:"subject_type"`
		EndpointAuth    string          `json:"token_endpoint_auth_method"`
		DpopBoundTokens bool            `json:"dpop_bound_access_tokens"`
		JwksURI         *string         `json:"jwks_uri"`
		Jwks            json.RawMessage `json:"jwks"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	if len(m.RedirectURIs) == 0 {
		return nil, errors.New("no redirect_uris")
	}
	for _, u := range m.RedirectURIs {
		if !isRedirectURI(u) {
			return nil, fmt.Errorf("invalid redirect URI %q", u)
		}
	}
	if m.ClientID != nil && *m.ClientID == "" {
		return nil, errors.New("empty client_id")
	}
	c := &attestingClient{}
	if m.JwksURI != nil {
		u, err := url.Parse(*m.JwksURI)
		if err != nil || u.Host == "" || (u.Scheme != "https" && !isLoopbackURL(u)) {
			return nil, fmt.Errorf("invalid jwks_uri %q", *m.JwksURI)
		}
		c.jwksURI = *m.JwksURI
	}
	if m.Jwks != nil {
		var err error
		if c.keys, err = parseAttestationKeys(m.Jwks); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func isLoopbackURL(u *url.URL) bool {
	h := u.Hostname()
	return u.Scheme == "http" && (h == "localhost" || h == "127.0.0.1" || h == "::1")
}

// isRedirectURI reports whether an OAuth redirect URI has an allowed form:
// https, http on a loopback IP, or a private-use scheme (RFC 8252).
func isRedirectURI(s string) bool {
	u, err := url.Parse(s)
	switch {
	case err != nil:
		return false
	case u.Scheme == "https":
		return u.Host != ""
	case u.Scheme == "http":
		return isLoopbackURL(u) && u.Hostname() != "localhost"
	}
	return strings.Contains(u.Scheme, ".")
}

// attestationKey is a public key of a client's JWKS.
type attestationKey struct {
	Kty    string   `json:"kty"`
	Crv    string   `json:"crv"`
	Kid    string   `json:"kid"`
	Alg    *string  `json:"alg"`
	Use    *string  `json:"use"`
	KeyOps []string `json:"key_ops"`
	key    jwk.Key
}

// privateJWKMembers are the JWK members that hold private or symmetric key
// material.
var privateJWKMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}

// parseAttestationKeys reads a JWKS, leaving out the keys an attestation can't
// be checked against, as RFC 7517 and the reference do: those without a kid,
// of an unknown type, or that are not public.
func parseAttestationKeys(raw []byte) ([]attestationKey, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return nil, err
	}
	if set.Keys == nil {
		return nil, errors.New("not a JWKS")
	}
	keys := make([]attestationKey, 0, len(set.Keys))
next:
	for _, rawKey := range set.Keys {
		var members map[string]json.RawMessage
		var k attestationKey
		if json.Unmarshal(rawKey, &members) != nil || json.Unmarshal(rawKey, &k) != nil || k.Kid == "" {
			continue
		}
		for _, private := range privateJWKMembers {
			if _, ok := members[private]; ok {
				continue next
			}
		}
		var err error
		if k.key, err = jwk.ParseKey(rawKey); err != nil {
			continue
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// attestationAlgs are the signature algorithms an attestation may use, with the
// key type and curve each needs. All are asymmetric: a client publishes its
// keys, so anyone could sign with a symmetric one.
var attestationAlgs = map[string]struct{ kty, crv string }{
	"RS256": {"RSA", ""}, "RS384": {"RSA", ""}, "RS512": {"RSA", ""},
	"PS256": {"RSA", ""}, "PS384": {"RSA", ""}, "PS512": {"RSA", ""},
	"ES256": {"EC", "P-256"}, "ES384": {"EC", "P-384"}, "ES512": {"EC", "P-521"},
	"EdDSA": {"OKP", "Ed25519"},
}

// The sizes of RSA key an attestation may use. The JWA specification sets the
// lower limit. The upper one is OpenSSL's, and so the reference's: Go has none,
// and took 10 seconds to verify with the largest key that fits in a request.
const minAttestationRSABits, maxAttestationRSABits = 2048, 16384

// selectAttestationKey returns the one key an attestation can have been signed
// with. If its header fits none of the client's keys, or leaves open which, the
// attestation is refused.
func selectAttestationKey(keys []attestationKey, alg, kid string) (*attestationKey, error) {
	need, ok := attestationAlgs[alg]
	if !ok {
		return nil, fmt.Errorf("unsupported alg %q", alg)
	}
	var found *attestationKey
	for i := range keys {
		k := &keys[i]
		if k.Kty != need.kty || (need.crv != "" && k.Crv != need.crv) ||
			(kid != "" && k.Kid != kid) ||
			(k.Alg != nil && *k.Alg != alg) ||
			(k.Use != nil && *k.Use != "sig") ||
			(k.KeyOps != nil && !slices.Contains(k.KeyOps, "verify")) {
			continue
		}
		if found != nil {
			return nil, errors.New("several keys fit the attestation")
		}
		found = k
	}
	if found == nil {
		return nil, errors.New("no key fits the attestation")
	}
	return found, nil
}

// verifyAttestationJWT checks an attestation's signature against the client's
// keys, then its audience and times.
func verifyAttestationJWT(token string, keys []attestationKey, parsed *space.ParsedToken, expectedAud string, now time.Time) error {
	k, err := selectAttestationKey(keys, parsed.Header.Alg, parsed.Header.Kid)
	if err != nil {
		return err
	}
	if k.Kty == "RSA" {
		var pub rsa.PublicKey
		if err := k.key.Raw(&pub); err != nil {
			return err
		}
		if bits := pub.N.BitLen(); bits < minAttestationRSABits || bits > maxAttestationRSABits {
			return fmt.Errorf("RSA key of %d bits", bits)
		}
	}
	payload, err := jws.Verify([]byte(token), jws.WithKey(jwa.SignatureAlgorithm(parsed.Header.Alg), k.key))
	if err != nil {
		return err
	}
	if !slices.Contains(parsed.Audience, expectedAud) {
		return errors.New("addressed to another audience")
	}
	var times struct {
		Nbf *float64 `json:"nbf"`
		Iat *float64 `json:"iat"`
	}
	if err := json.Unmarshal(payload, &times); err != nil {
		return err
	}
	if parsed.Payload.Exp <= now.Unix() {
		return errors.New("expired")
	}
	if times.Nbf != nil && *times.Nbf > float64(now.Unix()) {
		return errors.New("not valid yet")
	}
	return nil
}

// fetchClientMetadata fetches the metadata at a client_id, which must be served
// as JSON. A client_id may be any URL, and on a site that serves its users'
// uploads or pages, one of those could otherwise make its author an app of that
// site. The reference's attestation verifier doesn't check this, but its OAuth
// provider does, so an app it refuses can't sign anyone in either.
func (s *Server) fetchClientMetadata(ctx context.Context, clientID string) ([]byte, error) {
	b, header, err := s.fetchClientDocument(ctx, clientID)
	if err != nil {
		return nil, err
	}
	if mediaType, _, _ := strings.Cut(header.Get("Content-Type"), ";"); !strings.EqualFold(strings.TrimSpace(mediaType), "application/json") {
		return nil, fmt.Errorf("unexpected Content-Type %q fetching %q", mediaType, clientID)
	}
	return b, nil
}

// fetchClientJWKS fetches an app's keys, from where its metadata says they are.
func (s *Server) fetchClientJWKS(ctx context.Context, jwksURI string) ([]byte, error) {
	b, _, err := s.fetchClientDocument(ctx, jwksURI)
	return b, err
}

// fetchClientDocument fetches a document an app publishes. Redirects are
// refused: a client_id names the document itself, and one that pointed
// elsewhere would let the other server choose the app's keys.
func (s *Server) fetchClientDocument(ctx context.Context, u string) ([]byte, http.Header, error) {
	cli := s.spaceFetchHTTP
	if cli == nil {
		cli = s.attestationClients.init().http
	}
	direct := *cli
	direct.CheckRedirect = func(*http.Request, []*http.Request) error { return errors.New("unexpected redirect") }
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := direct.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, nil, fmt.Errorf("unexpected status %d fetching %q", resp.StatusCode, u)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxClientDocument+1))
	if err != nil {
		return nil, nil, err
	}
	if len(b) > maxClientDocument {
		return nil, nil, fmt.Errorf("%q is too large", u)
	}
	return b, resp.Header, nil
}

const maxClientDocument = 512 << 10
