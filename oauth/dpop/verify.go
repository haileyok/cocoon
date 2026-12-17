package dpop

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"gitlab.com/yawning/secp256k1-voi/secec"
)

// proofJWT is a proof whose signature has not been checked yet.
type proofJWT struct {
	alg       string
	jwk       map[string]any
	claims    map[string]any
	signed    string
	signature string
}

// parseProofJWT reads raw, and checks its header. Failures are described as the
// reference's JWT library (jose) does.
func parseProofJWT(raw string) (*proofJWT, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, unverifiable("Invalid Compact JWS", nil)
	}
	header, err := decodeJSONPart(parts[0])
	if err != nil || header == nil {
		return nil, unverifiable("JWS Protected Header is invalid", err)
	}
	// A JWT may not be accepted without understanding what it marks critical,
	// and no extension is understood here.
	if v, ok := header["crit"]; ok {
		names, _ := v.([]any)
		if len(names) == 0 {
			return nil, unverifiable(`"crit" (Critical) Header Parameter MUST be an array of non-empty strings when present`, nil)
		}
		return nil, unverifiable(fmt.Sprintf(`Extension Header Parameter "%v" is not recognized`, names[0]), nil)
	}
	alg, _ := header["alg"].(string)
	if alg == "" {
		return nil, unverifiable(`JWS "alg" (Algorithm) Header Parameter missing or invalid`, nil)
	}
	jwkMap, ok := header["jwk"].(map[string]any)
	if !ok {
		return nil, unverifiable(`"jwk" (JSON Web Key) Header Parameter must be a JSON object`, nil)
	}
	_, private := jwkMap["d"]
	_, symmetric := jwkMap["k"]
	if private || symmetric {
		return nil, unverifiable(`"jwk" (JSON Web Key) Header Parameter must be a public key`, nil)
	}
	// Case and the "application/" prefix don't matter (RFC 7515 4.1.9).
	typ, _ := header["typ"].(string)
	if strings.TrimPrefix(strings.ToLower(typ), "application/") != "dpop+jwt" {
		return nil, unverifiable(`unexpected "typ" JWT header value`, nil)
	}
	claims, err := decodeJSONPart(parts[1])
	if err != nil || claims == nil {
		return nil, unverifiable("JWT Claims Set must be a top-level JSON object", err)
	}
	return &proofJWT{alg: alg, jwk: jwkMap, claims: claims, signed: parts[0] + "." + parts[1], signature: parts[2]}, nil
}

// verify checks that the proof is signed by the key in its header, and returns
// that key's thumbprint.
func (p *proofJWT) verify() (jkt string, err error) {
	return verifySignature(p.alg, p.jwk, p.signed, p.signature)
}

// decodeJSONPart decodes a base64url JSON object. It returns nil for a JSON null.
func decodeJSONPart(part string) (map[string]any, error) {
	b, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// acceptedAlgs are the algorithms a proof may be signed with. EdDSA is not
// advertised, but the reference accepts it too.
var acceptedAlgs = append(slices.Clip(SigningAlgs), "EdDSA")

// The sizes of RSA key the reference verifies with: jose sets the lower limit,
// and OpenSSL the upper one (OPENSSL_RSA_MAX_MODULUS_BITS), beyond which it
// calls even a good signature bad.
const minRSABits, maxRSABits = 2048, 16384

// verifySignature checks signature over signed with the key in jwkMap, and
// returns the key's thumbprint. The signing method refuses a key of another
// type than alg's.
func verifySignature(alg string, jwkMap map[string]any, signed, signature string) (string, error) {
	if kty, _ := jwkMap["kty"].(string); kty != "EC" && kty != "RSA" && kty != "OKP" {
		return "", unverifiable(`Unsupported "kty" (Key Type) Parameter value`, nil)
	}
	if strings.HasPrefix(alg, "HS") {
		return "", unverifiable("", fmt.Errorf("symmetric alg %q", alg))
	}
	if !slices.Contains(acceptedAlgs, alg) {
		return "", unverifiable(fmt.Sprintf("alg %s is not supported either by JOSE or your javascript runtime", alg), nil)
	}
	if alg == "ES256K" {
		return verifyES256K(jwkMap, signed, signature)
	}
	b, err := json.Marshal(jwkMap)
	if err != nil {
		return "", unverifiable("", err)
	}
	key, err := jwk.ParseKey(b)
	if err != nil {
		return "", unverifiable("", err)
	}
	var pub any
	if err := key.Raw(&pub); err != nil {
		return "", unverifiable("", err)
	}
	// The key comes with the request, and Go verifies with a modulus of any
	// size, in time that grows faster than its square.
	if k, ok := pub.(*rsa.PublicKey); ok {
		bits := k.N.BitLen()
		if bits < minRSABits {
			return "", unverifiable("", fmt.Errorf("RSA key of %d bits", bits))
		}
		if bits > maxRSABits {
			return "", unverifiable("signature verification failed", fmt.Errorf("RSA key of %d bits", bits))
		}
	}
	err = jwt.GetSigningMethod(alg).Verify(signed, signature, pub)
	if errors.Is(err, jwt.ErrInvalidKeyType) {
		return "", unverifiable("", err)
	}
	if err != nil {
		return "", unverifiable("signature verification failed", err)
	}
	thumb, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", invalidProof("Failed to calculate jkt", err)
	}
	return base64.RawURLEncoding.EncodeToString(thumb), nil
}

// verifyES256K is verifySignature for secp256k1 keys, which neither the JWT nor
// the JWK library supports.
func verifyES256K(jwkMap map[string]any, signed, signature string) (string, error) {
	kty, _ := jwkMap["kty"].(string)
	crv, _ := jwkMap["crv"].(string)
	if kty != "EC" || crv != "secp256k1" {
		return "", unverifiable("", fmt.Errorf("ES256K with a %s %s key", kty, crv))
	}
	point := []byte{4} // SEC 1 uncompressed
	for _, name := range []string{"x", "y"} {
		v, _ := jwkMap[name].(string)
		b, err := base64.RawURLEncoding.DecodeString(v)
		if err != nil || len(b) != 32 {
			return "", unverifiable("", fmt.Errorf("bad secp256k1 coordinate %s: %w", name, err))
		}
		point = append(point, b...)
	}
	key, err := secec.NewPublicKey(point)
	if err != nil {
		return "", unverifiable("", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil {
		return "", unverifiable("Failed to base64url decode the signature", err)
	}
	// High-S signatures are valid in a JWT.
	digest := sha256.Sum256([]byte(signed))
	if !key.Verify(digest[:], sig, &secec.ECDSAOptions{Hash: crypto.SHA256, Encoding: secec.EncodingCompact}) {
		return "", unverifiable("signature verification failed", nil)
	}
	// RFC 7638: the required members, in this order.
	thumb := sha256.Sum256(fmt.Appendf(nil, `{"crv":"secp256k1","kty":"EC","x":"%s","y":"%s"}`,
		base64.RawURLEncoding.EncodeToString(point[1:33]), base64.RawURLEncoding.EncodeToString(point[33:])))
	return base64.RawURLEncoding.EncodeToString(thumb[:]), nil
}

// checkHtu checks that a proof's htu names the request's URL, apart from query
// and fragment.
func checkHtu(htu, reqURL string) error {
	u, err := url.Parse(htu)
	if err != nil || u.Scheme == "" {
		return invalidProof(`DPoP "htu" is not a valid URL`, err)
	}
	if u.User != nil && u.User.String() != "" {
		return invalidProof(`DPoP "htu" must not contain credentials`, nil)
	}
	if scheme := strings.ToLower(u.Scheme); scheme != "http" && scheme != "https" {
		return invalidProof(`DPoP "htu" must be http or https`, nil)
	}
	req, err := url.Parse(reqURL)
	if err != nil {
		return fmt.Errorf("parsing the request's own URL: %w", err)
	}
	if normalizeURL(u) != normalizeURL(req) {
		return invalidProof(`DPoP "htu" mismatch`, nil)
	}
	return nil
}

var encodedDot = strings.NewReplacer("%2e", ".", "%2E", ".")

// normalizeURL reduces u to origin plus path, with dot segments resolved as
// the reference's URL parser does: percent-encoded dots count as dots.
func normalizeURL(u *url.URL) string {
	origin := helpers.OauthNormalizeHtu(&url.URL{Scheme: u.Scheme, Host: u.Host})
	segments := strings.Split(strings.TrimPrefix(u.EscapedPath(), "/"), "/")
	var path []string
	for i, segment := range segments {
		switch encodedDot.Replace(segment) {
		case "..":
			path = path[:max(len(path)-1, 0)]
		case ".":
		default:
			path = append(path, segment)
			continue
		}
		if i == len(segments)-1 {
			path = append(path, "")
		}
	}
	return origin + strings.Join(path, "/")
}
