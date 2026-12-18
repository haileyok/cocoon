package server

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/haileyok/cocoon/oauth/client"
	"github.com/haileyok/cocoon/oauth/oautherr"
	"github.com/haileyok/cocoon/oauth/provider"
	"github.com/haileyok/cocoon/oauth/scopes"
	"github.com/jcalabro/atmos"
)

// authorizationParams are the parameters of a pushed authorization request
// before they are checked against the client.
type authorizationParams struct {
	provider.ParRequest
	// hasRedirectURI is whether the client sent one.
	hasRedirectURI bool
	// authorizationDetails is whether the client sent any (RFC 9396).
	authorizationDetails bool
	// unsupported names the first parameter sent that atproto has no use for.
	unsupported string
}

var (
	oauthScopePattern = regexp.MustCompile(`^[\x21\x23-\x5B\x5D-\x7E]+(?: [\x21\x23-\x5B\x5D-\x7E]+)*$`)
	uiLocalesPattern  = regexp.MustCompile(`^[a-z]{2,3}(-[A-Z]{2})?( [a-z]{2,3}(-[A-Z]{2})?)*$`)
	privateUseScheme  = regexp.MustCompile(`^[^.:]+(?:\.[^.:]+)+:`)
)

func checkRedirectURI(uri string) string {
	switch {
	case strings.HasPrefix(uri, "http://localhost"):
		return `Use of "localhost" hostname is not allowed (RFC 8252), use a loopback IP such as "127.0.0.1" instead`
	case strings.HasPrefix(uri, "https:"), strings.HasPrefix(uri, "http:"), privateUseScheme.MatchString(uri):
		// Whether it is one of the client's decides the rest.
		return ""
	}
	return `URL must use the "https:" or "http:" protocol, or a private-use URI scheme (RFC 8252)`
}

// readAuthorizationParams reads the parameters of a pushed authorization
// request, applying the reference's schema for them
// (oauth-authorization-request-parameters.ts). Anything it doesn't name is
// ignored, as OAuth asks.
func readAuthorizationParams(params oauthParams, credentials provider.AuthenticateClientRequestBase) (*authorizationParams, error) {
	c := &oauthParamCheck{params: params}
	p := &authorizationParams{ParRequest: provider.ParRequest{AuthenticateClientRequestBase: credentials}}

	p.State = c.optional("state")
	if uri := c.optional("redirect_uri", checkRedirectURI); uri != nil {
		p.RedirectURI, p.hasRedirectURI = *uri, true
	}
	if scope := c.optional("scope", matching(oauthScopePattern, "Invalid OAuth scope")); scope != nil {
		p.Scope = *scope
	}
	if _, ok := params["response_type"]; !ok {
		c.unparseable("response_type", "Required")
	} else if rt := c.oneOf("response_type", "code", "token", "none", "code id_token token", "code id_token", "code token", "id_token token", "id_token"); rt != nil {
		p.ResponseType = *rt
	}
	p.CodeChallenge = c.optional("code_challenge")
	if m := c.oneOf("code_challenge_method", "S256", "plain"); m != nil {
		p.CodeChallengeMethod = *m
	}
	if jkt := c.optional("dpop_jkt"); jkt != nil && *jkt != "" {
		p.DpopJkt = jkt
	}
	p.ResponseMode = c.oneOf("response_mode", "query", "fragment", "form_post")
	nonce := c.optional("nonce")
	if v, ok := params["max_age"]; ok {
		checkMaxAge(c, v)
	}
	p.LoginHint = c.optional("login_hint", minLength(1))
	c.optional("ui_locales", matching(uiLocalesPattern, "Invalid"))
	idTokenHint := c.optional("id_token_hint")
	c.oneOf("display", "page", "popup", "touch", "wap")
	p.Prompt = c.oneOf("prompt", "none", "login", "consent", "select_account", "create")
	if v, ok := params["authorization_details"]; ok {
		p.authorizationDetails = true
		if list, isList := v.([]any); !isList {
			c.unparseable("authorization_details", "Expected array, received "+jsonTypeName(v))
		} else if len(list) == 0 {
			p.authorizationDetails = false
		}
	}

	if len(c.issues) > 0 {
		description := "Invalid authorization request: " + c.String()
		if c.unparsed {
			// What the reference says of the alternative, a signed or unsigned
			// request object.
			description += ", or Required at body.request, or Required at body.request"
		}
		return nil, oautherr.New(oautherr.InvalidRequest, description, nil)
	}

	_, hasClaims := params["claims"]
	switch {
	case hasClaims:
		p.unsupported = "claims"
	case idTokenHint != nil:
		p.unsupported = "id_token_hint"
	case nonce != nil:
		p.unsupported = "nonce"
	}
	return p, nil
}

// checkMaxAge checks max_age, which has no effect here: like the reference,
// this server asks for consent on its own terms.
func checkMaxAge(c *oauthParamCheck, v any) {
	var n float64
	switch v := v.(type) {
	case float64:
		n = v
	case string:
		parsed, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil {
			c.unparseable("max_age", "Expected number, received string")
			return
		}
		n = parsed
	default:
		c.unparseable("max_age", "Expected number, received "+jsonTypeName(v))
		return
	}
	if n != math.Trunc(n) {
		c.refuse("max_age", "Expected integer, received float")
	} else if n < 0 {
		c.refuse("max_age", "Number must be greater than or equal to 0")
	}
}

func invalidRequest(format string, args ...any) error {
	return oautherr.New(oautherr.InvalidRequest, fmt.Sprintf(format, args...), nil)
}

// invalidScope has no constant in oautherr.
const invalidScope = "invalid_scope"

// checkAuthorizationRequest checks a pushed authorization request against its
// client and atproto's rules, in the reference's order (client.ts
// validateRequest, then request-manager.ts validate), and returns the request
// to store: with its redirect_uri filled in, the scopes this server doesn't
// know dropped, the login hint in lower case, and no credentials.
func checkAuthorizationRequest(c *client.Client, confidential bool, p *authorizationParams) (*provider.ParRequest, error) {
	req := p.ParRequest
	req.ClientAssertionType, req.ClientAssertion = nil, nil

	if p.hasRedirectURI {
		if !c.IsRedirectURIAllowed(req.RedirectURI) {
			return nil, invalidRequest("Invalid redirect_uri %s", req.RedirectURI)
		}
	} else {
		if len(c.Metadata.RedirectURIs) != 1 {
			return nil, invalidRequest("redirect_uri is required")
		}
		req.RedirectURI = c.Metadata.RedirectURIs[0]
	}

	if req.Scope != "" {
		if err := checkDeclaredScopes(req.Scope, c.Metadata.Scope); err != nil {
			return nil, err
		}
	}
	// A client may leave response_types out; it then means "code".
	responseTypes := c.Metadata.ResponseTypes
	if len(responseTypes) == 0 {
		responseTypes = []string{"code"}
	}
	if !slices.Contains(responseTypes, req.ResponseType) {
		return nil, invalidRequest("Invalid response_type %q requested by the client", req.ResponseType)
	}
	if p.authorizationDetails {
		return nil, invalidRequest(`Client Metadata does not declare any "authorization_details"`)
	}
	if p.unsupported != "" {
		return nil, invalidRequest("Unsupported %q parameter", p.unsupported)
	}
	if req.ResponseType != "code" {
		return nil, oautherr.New("unsupported_response_type", fmt.Sprintf("Unsupported response_type %q", req.ResponseType), nil)
	}

	requested := strings.Split(req.Scope, " ")
	req.Scope = scopes.FilterSupported(req.Scope)

	if req.CodeChallenge == nil || *req.CodeChallenge == "" {
		if req.CodeChallengeMethod != "" {
			return nil, invalidRequest("code_challenge is required when code_challenge_method is provided")
		}
		return nil, invalidRequest("Use of PKCE is required")
	}
	if !slices.Contains(requested, "atproto") {
		return nil, oautherr.New(invalidScope, `The "atproto" scope is required`, nil)
	}
	if slices.Contains(requested, "openid") {
		return nil, oautherr.New(invalidScope, "OpenID Connect is not compatible with atproto", nil)
	}
	// With plain, the default, the challenge is the verifier.
	if req.CodeChallengeMethod != "S256" {
		return nil, invalidRequest(`atproto requires use of "S256" code_challenge_method`)
	}

	// Anyone can claim to be a public client, so one can't sign a user in
	// without asking them. The reference also turns a public client's other
	// prompts into "consent". There is no need to here: the authorize page
	// always asks for consent.
	if !confidential && req.Prompt != nil && *req.Prompt == "none" {
		return nil, invalidRequest("Public clients are not allowed to use silent-sign-on")
	}

	if req.LoginHint != nil {
		hint := strings.ToLower(*req.LoginHint)
		did, didErr := atmos.ParseDID(hint)
		_, handleErr := atmos.ParseHandle(hint)
		isDID := didErr == nil && (did.Method() == "plc" || did.Method() == "web")
		if !isDID && handleErr != nil {
			return nil, invalidRequest("Invalid login_hint %q", hint)
		}
		req.LoginHint = &hint
	}
	return &req, nil
}
