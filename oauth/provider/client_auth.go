package provider

import (
	"context"
	"crypto"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/haileyok/cocoon/oauth/client"
	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/dpop"
)

type AuthenticateClientOptions struct {
	AllowMissingDpopProof bool
}

// ValidateBinding compares an already-authenticated client with the saved
// session binding. Public or absent bindings may upgrade to confidential auth;
// a confidential binding must retain its key identity, not its assertion nonce.
func (initial ClientAuth) ValidateBinding(current ClientAuth) error {
	switch initial.Method {
	case "", "none":
		return nil
	case "private_key_jwt", constants.ClientAssertionTypeJwtBearer:
		if current.Method != "private_key_jwt" {
			return errors.New("client authentication method mismatch")
		}
		if current.Kid != initial.Kid || current.Alg != initial.Alg || current.Jkt != initial.Jkt {
			return errors.New("session was initiated with a different client key")
		}
		return nil
	default:
		return fmt.Errorf("unsupported saved client authentication method %q", initial.Method)
	}
}

type AuthenticateClientRequestBase struct {
	ClientID            string  `form:"client_id" json:"client_id" query:"client_id" validate:"required"`
	ClientAssertionType *string `form:"client_assertion_type" json:"client_assertion_type,omitempty" query:"client_assertion_type"`
	ClientAssertion     *string `form:"client_assertion" json:"client_assertion,omitempty" query:"client_assertion"`
}

func (p *Provider) AuthenticateClient(ctx context.Context, req AuthenticateClientRequestBase, proof *dpop.Proof, opts *AuthenticateClientOptions) (*client.Client, *ClientAuth, error) {
	client, err := p.ClientManager.GetClient(ctx, req.ClientID)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get client: %w", err)
	}

	if client.Metadata.DpopBoundAccessTokens && proof == nil && (opts == nil || !opts.AllowMissingDpopProof) {
		return nil, nil, errors.New("dpop proof required")
	}

	if proof != nil && !client.Metadata.DpopBoundAccessTokens {
		return nil, nil, errors.New("dpop proof not allowed for this client")
	}

	clientAuth, err := p.Authenticate(ctx, req, client)
	if err != nil {
		return nil, nil, err
	}

	if clientAuth.Method == "private_key_jwt" {
		// As the reference does: clients must not sign DPoP proofs with their
		// client assertion key.
		if proof != nil && proof.JKT == clientAuth.Jkt {
			return nil, nil, errors.New("the DPoP proof must be signed with a different key than the client assertion")
		}

	}

	// The assertion's jti is not recorded here: the caller records it with
	// ConsumeParAssertion or ConsumeTokenAssertion once the request is
	// otherwise valid, so failed requests do not fill the replay cache.
	return client, clientAuth, nil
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

func (p *Provider) Authenticate(_ context.Context, req AuthenticateClientRequestBase, client *client.Client) (*ClientAuth, error) {
	metadata := client.Metadata

	if metadata.TokenEndpointAuthMethod == "none" {
		return &ClientAuth{
			Method: "none",
		}, nil
	}

	if metadata.TokenEndpointAuthMethod == "private_key_jwt" {
		if req.ClientAssertion == nil {
			return nil, errors.New(`client authentication method "private_key_jwt" requires a "client_assertion`)
		}

		if req.ClientAssertionType == nil {
			return nil, errors.New(`client authentication method "private_key_jwt" requires a "client_assertion_type"`)
		}

		if *req.ClientAssertionType != constants.ClientAssertionTypeJwtBearer {
			return nil, fmt.Errorf("unsupported client_assertion_type %s", *req.ClientAssertionType)
		}

		token, _, err := jwt.NewParser().ParseUnverified(*req.ClientAssertion, jwt.MapClaims{})
		if err != nil {
			return nil, fmt.Errorf("error parsing client assertion: %w", err)
		}

		kid, ok := token.Header["kid"].(string)
		if !ok || kid == "" {
			return nil, errors.New(`"kid" required in client_assertion`)
		}

		var rawKey any
		key, ok := client.JWKS.LookupKeyID(kid)
		if !ok {
			return nil, fmt.Errorf("no key with kid %q in client jwks", kid)
		}
		if err := key.Raw(&rawKey); err != nil {
			return nil, fmt.Errorf("failed to extract raw key: %w", err)
		}

		// Skip MapClaims.Valid's zero-tolerance time checks and enforce them
		// explicitly below with a small bounded allowance for clock skew between
		// the OAuth client and authorization server. Signature and algorithm
		// verification still happen here.
		token, err = (&jwt.Parser{SkipClaimsValidation: true}).Parse(*req.ClientAssertion, func(token *jwt.Token) (any, error) {
			if token.Method.Alg() != jwt.SigningMethodES256.Alg() {
				return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
			}

			return rawKey, nil
		})
		if err != nil {
			return nil, fmt.Errorf(`unable to verify "client_assertion" jwt: %w`, err)
		}

		if !token.Valid {
			return nil, errors.New("client_assertion jwt is invalid")
		}

		claims, ok := token.Claims.(jwt.MapClaims)
		if !ok {
			return nil, errors.New("no claims in client_assertion jwt")
		}

		// RFC 7523 §3, as the reference checks them: "iss" and "sub" are the
		// client_id, and "aud" is required and must name this authorization
		// server (a string, or an array containing it).
		iss, _ := claims["iss"].(string)
		if iss != metadata.ClientID {
			return nil, errors.New("issuer must be client_id")
		}

		sub, _ := claims["sub"].(string)
		if sub != metadata.ClientID {
			return nil, errors.New("subject must be client_id")
		}

		if !audienceIncludes(claims["aud"], p.Issuer()) {
			return nil, fmt.Errorf("audience must include %s", p.Issuer())
		}

		iat, iatOk := claims["iat"].(float64)
		if !iatOk {
			return nil, errors.New(`invalid client_assertion jwt: "iat" is missing`)
		}

		now := time.Now()
		iatTime := time.Unix(int64(iat), 0)
		if iatTime.After(now.Add(constants.ClientAssertionClockSkew)) {
			return nil, errors.New("client_assertion jwt issued too far in the future")
		}
		if now.Sub(iatTime) > constants.ClientAssertionMaxAge {
			return nil, errors.New("client_assertion jwt too old")
		}

		if nbf, ok := claims["nbf"].(float64); ok && time.Unix(int64(nbf), 0).After(now.Add(constants.ClientAssertionClockSkew)) {
			return nil, errors.New("client_assertion jwt is not valid yet")
		}
		if exp, ok := claims["exp"].(float64); ok && time.Unix(int64(exp), 0).Before(now.Add(-constants.ClientAssertionClockSkew)) {
			return nil, errors.New("client_assertion jwt is expired")
		}

		jti, _ := claims["jti"].(string)
		if jti == "" {
			return nil, errors.New(`invalid client_assertion jwt: "jti" is missing`)
		}

		var exp *float64
		if maybeExp, ok := claims["exp"].(float64); ok {
			exp = &maybeExp
		}

		alg := token.Header["alg"].(string)

		thumbBytes, err := key.Thumbprint(crypto.SHA256)
		if err != nil {
			return nil, fmt.Errorf("failed to calculate thumbprint: %w", err)
		}

		thumb := base64.RawURLEncoding.EncodeToString(thumbBytes)

		return &ClientAuth{
			Method: "private_key_jwt",
			Jti:    jti,
			Exp:    exp,
			Jkt:    thumb,
			Alg:    alg,
			Kid:    kid,
		}, nil
	}

	return nil, fmt.Errorf("auth method %s is not implemented in this pds", metadata.TokenEndpointAuthMethod)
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
