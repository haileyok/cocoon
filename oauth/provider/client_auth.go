package provider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/haileyok/cocoon/oauth/client"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/dpop"
	"github.com/haileyok/cocoon/oauth/oautherr"
)

// ClientAssertionAlgs are the algorithms the reference advertises for client
// assertions and DPoP proofs, in its order (crypto.ts VERIFY_ALGOS).
var ClientAssertionAlgs = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES256K", "ES384", "ES512"}

type AuthenticateClientOptions struct {
	AllowMissingDpopProof bool
}

// ValidateBinding compares an already-authenticated client with the saved
// session binding. Public or absent bindings may upgrade to confidential auth;
// a confidential binding must retain its key identity, not its assertion nonce.
// The errors are sent to the client as they are, worded like the reference's.
func (initial ClientAuth) ValidateBinding(current ClientAuth) error {
	switch initial.Method {
	case "", "none":
		return nil
	case "private_key_jwt", constants.ClientAssertionTypeJwtBearer:
		if current.Method != "private_key_jwt" {
			return fmt.Errorf("Client authentication method mismatch (expected %s)", initial.Method)
		}
		if current.Kid != initial.Kid || current.Alg != initial.Alg || current.Jkt != initial.Jkt {
			return errors.New("The session was initiated with a different key than the client assertion currently used")
		}
		return nil
	default:
		return fmt.Errorf("Invalid method %q", initial.Method)
	}
}

type AuthenticateClientRequestBase struct {
	ClientID            string  `form:"client_id" json:"client_id" query:"client_id" validate:"required"`
	ClientAssertionType *string `form:"client_assertion_type" json:"client_assertion_type,omitempty" query:"client_assertion_type"`
	ClientAssertion     *string `form:"client_assertion" json:"client_assertion,omitempty" query:"client_assertion"`
}

// AuthenticateClient looks up the client and checks its credentials. Its errors
// are *oautherr.Error: oautherr.Respond sends the reference's code and text, and
// the cause stays with the error for logs.
func (p *Provider) AuthenticateClient(ctx context.Context, req AuthenticateClientRequestBase, proof *dpop.Proof, opts *AuthenticateClientOptions) (*client.Client, *ClientAuth, error) {
	client, err := p.ClientManager.GetClient(ctx, req.ClientID)
	if err != nil {
		return nil, nil, err
	}

	if client.Metadata.DpopBoundAccessTokens && proof == nil && (opts == nil || !opts.AllowMissingDpopProof) {
		return nil, nil, invalidDpopProof("DPoP proof required")
	}

	if proof != nil && !client.Metadata.DpopBoundAccessTokens {
		return nil, nil, invalidDpopProof("DPoP proof not allowed for this client")
	}

	clientAuth, err := p.Authenticate(ctx, req, client)
	if err != nil {
		return nil, nil, err
	}

	if clientAuth.Method == "private_key_jwt" {
		// As the reference does: clients must not sign DPoP proofs with their
		// client assertion key.
		if proof != nil && proof.JKT == clientAuth.Jkt {
			return nil, nil, oautherr.New(oautherr.InvalidRequest, "The DPoP proof must be signed with a different key than the client assertion", nil)
		}

	}

	// The assertion's jti is not recorded here: the caller records it with
	// ConsumeParAssertion or ConsumeTokenAssertion once the request is
	// otherwise valid, so failed requests do not fill the replay cache.
	return client, clientAuth, nil
}

// invalidDpopProof is the reference's InvalidDpopProofError.
func invalidDpopProof(description string) error {
	return &oautherr.Error{
		Code: oautherr.InvalidDpopProof, Description: description, Status: http.StatusUnauthorized,
		WWWAuthenticate: fmt.Sprintf(`DPoP algs="%s", error="%s", error_description="%s"`,
			strings.Join(ClientAssertionAlgs, " "), oautherr.InvalidDpopProof, description),
	}
}

// ErrClientAssertionReplayed is returned when a client assertion's jti was
// already used.
var ErrClientAssertionReplayed = errors.New("private_key_jwt jti reused")

// ConsumeParAssertion records the jti of a private_key_jwt assertion accepted
// at PAR (RFC 7523 §3 item 7), so a captured assertion cannot be replayed
// while it could still be accepted. Call it once the request has passed its
// checks. Public clients have nothing to record. It returns
// ErrClientAssertionReplayed for a reused jti and dpop.ErrReplayCacheFull
// when the PAR pool or the client's share is full.
func (p *Provider) ConsumeParAssertion(clientID string, auth *ClientAuth) error {
	return p.consumeAssertion(parAssertionPool, clientID, auth)
}

// ConsumeTokenAssertion is ConsumeParAssertion for the token endpoint, called
// once the code or refresh token has been validated. A jti used at PAR is
// refused here too.
func (p *Provider) ConsumeTokenAssertion(clientID string, auth *ClientAuth) error {
	return p.consumeAssertion(tokenAssertionPool, clientID, auth)
}

func (p *Provider) consumeAssertion(pool int, clientID string, auth *ClientAuth) error {
	if auth == nil || auth.Method != "private_key_jwt" {
		return nil
	}
	unique, err := p.clientAuthReplay.Unique(pool, clientID, clientAssertionReplayKey(clientID, auth.Jti), clientAssertionReplayTTL(auth.Exp, time.Now()))
	if err != nil {
		return fmt.Errorf("client assertion refused: %w", err)
	}
	if !unique {
		return ErrClientAssertionReplayed
	}
	return nil
}

// clientAssertionReplayKey scopes a jti to its client. The length prefix keeps
// distinct (client_id, jti) pairs from producing the same key.
func clientAssertionReplayKey(clientID, jti string) string {
	return fmt.Sprintf("Auth@%d:%s:%s", len(clientID), clientID, jti)
}

// clientAssertionReplayTTL is how long an assertion accepted at now could
// still be accepted: until its iat is older than ClientAssertionMaxAge (iat
// may be up to ClientAssertionClockSkew in the future), and no later than its
// exp plus the same skew.
func clientAssertionReplayTTL(exp *float64, now time.Time) time.Duration {
	ttl := constants.ClientAssertionMaxAge + constants.ClientAssertionClockSkew
	if exp != nil {
		untilExp := time.Unix(int64(*exp), 0).Add(constants.ClientAssertionClockSkew).Sub(now)
		if untilExp < ttl {
			ttl = untilExp
		}
	}
	return ttl + time.Second
}

// assertionFailed refuses a client assertion for a reason the caller is told.
// The reasons are jose's, which the reference passes on.
func assertionFailed(reason string, cause error) error {
	return oautherr.New(oautherr.InvalidClient, `Validation of "client_assertion" failed: `+reason, cause)
}

func (p *Provider) Authenticate(_ context.Context, req AuthenticateClientRequestBase, client *client.Client) (*ClientAuth, error) {
	metadata := client.Metadata

	if metadata.TokenEndpointAuthMethod == "none" {
		return &ClientAuth{
			Method: "none",
		}, nil
	}

	if metadata.TokenEndpointAuthMethod == "private_key_jwt" {
		// The reference ignores an assertion that has another type or is not
		// shaped like a signed JWT, and then finds none.
		if req.ClientAssertion == nil || req.ClientAssertionType == nil ||
			*req.ClientAssertionType != constants.ClientAssertionTypeJwtBearer || !signedJWT.MatchString(*req.ClientAssertion) {
			return nil, oautherr.New(oautherr.InvalidRequest, `client authentication method "private_key_jwt" required a "client_assertion"`, nil)
		}

		header, claims, thumb, err := verifyAssertion(client.Keys, *req.ClientAssertion)
		if err != nil {
			return nil, err
		}
		if err := checkAssertionClaims(claims, metadata.ClientID, p.Issuer(), time.Now()); err != nil {
			return nil, err
		}
		kid, ok := header["kid"].(string)
		if !ok {
			return nil, oautherr.New(oautherr.InvalidClient, `"kid" required in client_assertion`, nil)
		}

		// The reference takes a jti of any type, and any value but a missing one.
		jti, ok := claims["jti"].(string)
		if !ok {
			jti = fmt.Sprintf("%v", claims["jti"])
		}

		var exp *float64
		if maybeExp, ok := claims["exp"].(float64); ok {
			exp = &maybeExp
		}

		alg, _ := header["alg"].(string)
		return &ClientAuth{
			Method: "private_key_jwt",
			Jti:    jti,
			Exp:    exp,
			Jkt:    thumb,
			Alg:    alg,
			Kid:    kid,
		}, nil
	}

	return nil, oautherr.New(oautherr.InvalidClientMetadata, `Unsupported token_endpoint_auth_method "`+metadata.TokenEndpointAuthMethod+`"`, nil)
}

// signedJWT is the reference's signedJwtSchema: three base64url segments of at
// least two characters.
var signedJWT = regexp.MustCompile(`^[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}\.[A-Za-z0-9_-]{2,}$`)

// verifyAssertion checks an assertion's signature with whichever of the client's
// keys its header names, and returns its parts and the key's thumbprint. What the
// client declares in token_endpoint_auth_signing_alg plays no part, as in the
// reference.
func verifyAssertion(keys []client.Key, assertion string) (header, claims map[string]any, thumbprint string, err error) {
	parts := strings.Split(assertion, ".")
	if header, err = decodeJSONPart(parts[0]); err != nil {
		return nil, nil, "", assertionFailed("JWS Protected Header is invalid", err)
	}
	if crit, ok := header["crit"]; ok {
		name := crit
		if names, ok := crit.([]any); ok && len(names) > 0 {
			name = names[0]
		}
		return nil, nil, "", assertionFailed(fmt.Sprintf(`Extension Header Parameter "%v" is not recognized`, name), nil)
	}
	alg, _ := header["alg"].(string)
	if alg == "" {
		return nil, nil, "", assertionFailed(`JWS "alg" (Algorithm) Header Parameter missing or invalid`, nil)
	}
	var kid *string
	if v, ok := header["kid"].(string); ok {
		kid = &v
	}
	key, err := client.SelectKey(keys, alg, kid)
	if err != nil {
		return nil, nil, "", assertionFailed(err.Error(), nil)
	}
	thumbprint, err = key.Verify(alg, parts[0]+"."+parts[1], parts[2])
	if errors.Is(err, client.ErrBadSignature) {
		return nil, nil, "", assertionFailed(client.ErrBadSignature.Error(), err)
	} else if err != nil {
		return nil, nil, "", oautherr.New(oautherr.InvalidClient, `Unable to verify "client_assertion" JWT`, err)
	}
	if claims, err = decodeJSONPart(parts[1]); err != nil {
		return nil, nil, "", assertionFailed("JWT Claims Set must be a top-level JSON object", err)
	}
	return header, claims, thumbprint, nil
}

func decodeJSONPart(part string) (map[string]any, error) {
	b, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("not a JSON object")
	}
	return m, nil
}

// checkAssertionClaims makes the RFC 7523 §3 checks in the order jose makes them
// for the reference, so the first failure reported is the same. "iss" and "sub"
// are the client_id, and "aud" must name this authorization server (a string, or
// an array containing it). "exp" is optional, as in the reference.
//
// Times get ClientAssertionClockSkew of tolerance, where the reference allows
// none. That is deliberate.
func checkAssertionClaims(claims map[string]any, clientID, issuer string, now time.Time) error {
	for _, claim := range []string{"iss", "sub", "aud", "iat", "jti"} {
		if _, ok := claims[claim]; !ok {
			return assertionFailed(`missing required "`+claim+`" claim`, nil)
		}
	}
	if claims["iss"] != any(clientID) {
		return assertionFailed(`unexpected "iss" claim value`, nil)
	}
	if claims["sub"] != any(clientID) {
		return assertionFailed(`unexpected "sub" claim value`, nil)
	}
	if !audienceIncludes(claims["aud"], issuer) {
		return assertionFailed(`unexpected "aud" claim value`, nil)
	}

	iat, ok := claims["iat"].(float64)
	if !ok {
		return assertionFailed(`"iat" claim must be a number`, nil)
	}
	epoch, skew := float64(now.Unix()), constants.ClientAssertionClockSkew.Seconds()
	if v, ok := claims["nbf"]; ok {
		if nbf, ok := v.(float64); !ok {
			return assertionFailed(`"nbf" claim must be a number`, nil)
		} else if nbf > epoch+skew {
			return assertionFailed(`"nbf" claim timestamp check failed`, nil)
		}
	}
	if v, ok := claims["exp"]; ok {
		if exp, ok := v.(float64); !ok {
			return assertionFailed(`"exp" claim must be a number`, nil)
		} else if exp <= epoch-skew {
			return assertionFailed(`"exp" claim timestamp check failed`, nil)
		}
	}
	if epoch-iat > constants.ClientAssertionMaxAge.Seconds() {
		return assertionFailed(`"iat" claim timestamp check failed (too far in the past)`, nil)
	}
	if iat > epoch+skew {
		return assertionFailed(`"iat" claim timestamp check failed (it should be in the past)`, nil)
	}
	return nil
}

// audienceIncludes reports whether a JWT "aud" claim, a string or an array of
// strings, contains want. A missing claim includes nothing.
func audienceIncludes(aud any, want string) bool {
	switch aud := aud.(type) {
	case string:
		return aud == want
	case []any:
		for _, a := range aud {
			if s, ok := a.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}
