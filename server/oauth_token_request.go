package server

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/oautherr"
	"github.com/haileyok/cocoon/oauth/provider"
)

type OauthTokenRequest struct {
	provider.AuthenticateClientRequestBase
	GrantType    string
	Code         string
	CodeVerifier *string
	RedirectURI  string
	RefreshToken string
}

var codeVerifierPattern = regexp.MustCompile(`^[a-zA-Z0-9\-._~]+$`)

// invalidGrant is the code for nearly everything the token endpoint refuses:
// the reference gives it to unreadable requests too.
func invalidGrant(format string, args ...any) error {
	return oautherr.New(oautherr.InvalidGrant, fmt.Sprintf(format, args...), nil)
}

func serverError(description string, cause error) error {
	return &oautherr.Error{Code: "server_error", Description: description, Status: http.StatusInternalServerError, Cause: cause}
}

// readTokenRequest reads a token request, applying the reference's schemas for
// it (oauth-token-request.ts and the grants it names).
func readTokenRequest(params oauthParams) (*OauthTokenRequest, error) {
	credentials, err := readClientCredentials(params)
	if err != nil {
		return nil, oautherr.New(oautherr.InvalidGrant, err.Error(), nil)
	}
	req := &OauthTokenRequest{AuthenticateClientRequestBase: credentials}
	req.GrantType, _ = params["grant_type"].(string)

	c := &oauthParamCheck{params: params}
	switch req.GrantType {
	case "authorization_code":
		req.Code = c.required("code", minLength(1))
		req.RedirectURI = c.required("redirect_uri", checkRedirectURI)
		req.CodeVerifier = c.optional("code_verifier", minLength(43), maxLength(128), matching(codeVerifierPattern, "Invalid"))
	case "refresh_token":
		req.RefreshToken = c.required("refresh_token", minLength(1))
	case "password", "client_credentials":
		// Known to the reference's schema, but supported by neither server.
	default:
		c.refuse("grant_type", "Invalid discriminator value. Expected 'authorization_code' | 'refresh_token' | 'password' | 'client_credentials'")
	}
	if len(c.issues) > 0 {
		return nil, invalidGrant("Invalid request payload: %s", c)
	}
	return req, nil
}

// checkGrantType refuses a grant that the server or the client doesn't do.
// Nothing is looked up before, so a refused client keeps its code or session.
func checkGrantType(grantType string, clientGrantTypes []string) error {
	if grantType != "authorization_code" && grantType != "refresh_token" {
		return invalidGrant("Grant type %q is not supported by the server", grantType)
	}
	if !slices.Contains(clientGrantTypes, grantType) {
		return invalidGrant("%q grant type is not allowed for this client", grantType)
	}
	return nil
}

// unknownCredential says that a code or refresh token wasn't found, and, if it
// can't have come from this server, why.
func unknownCredential(kind, param, value, prefix string, bytesLength int) string {
	var problems []string
	if want := len(prefix) + 2*bytesLength; len(value) != want {
		problems = append(problems, fmt.Sprintf("String must contain exactly %d character(s) at %s", want, param))
	}
	if !strings.HasPrefix(value, prefix) {
		problems = append(problems, fmt.Sprintf("Invalid %s format at %s", kind, param))
	}
	if len(problems) == 0 {
		return "Invalid " + kind
	}
	return "Invalid " + kind + ": " + strings.Join(problems, "; ")
}

func unknownCode(code string) string {
	return unknownCredential("code", "code", code, constants.CodePrefix, constants.CodeBytesLength)
}

func unknownRefreshToken(token string) string {
	return unknownCredential("refresh token", "refresh_token", token, constants.RefreshTokenPrefix, constants.RefreshTokenBytesLength)
}

// checkClientBinding checks that the client that presents a code or refresh
// token authenticated as the one it was issued to did. The description is ""
// if so; cause is for the logs.
func checkClientBinding(initial, current provider.ClientAuth) (description string, cause error) {
	err := initial.ValidateBinding(current)
	switch {
	case err == nil:
		return "", nil
	case current.Method != "private_key_jwt":
		return fmt.Sprintf("Client authentication method mismatch (expected %s)", initial.Method), err
	default:
		return "The session was initiated with a different key than the client assertion currently used", err
	}
}
