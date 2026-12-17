package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/haileyok/cocoon/oauth/constants"
	"github.com/haileyok/cocoon/oauth/oautherr"
	"github.com/haileyok/cocoon/oauth/provider"
)

// oauthParams are the parameters of a PAR, token or revocation request: the
// fields of a form, or the members of a JSON object.
type oauthParams map[string]any

// oauthBodyLimit is the reference's limit for these requests.
const oauthBodyLimit = 100 * 1024

var jsonMediaType = regexp.MustCompile(`^application/(.+\+)?json$`)

// readOauthParams reads the body of a PAR, token or revocation request. Its
// errors are the reference's (lib/http/parser.ts and stream.ts).
func readOauthParams(req *http.Request) (oauthParams, error) {
	fail := func(status int, description string, cause error) error {
		return &oautherr.Error{Code: oautherr.InvalidRequest, Description: description, Status: status, Cause: cause}
	}

	contentType := req.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil, fail(http.StatusUnsupportedMediaType, "Invalid content-type header", err)
	}
	isJSON := jsonMediaType.MatchString(mediaType)
	if !isJSON && mediaType != "application/x-www-form-urlencoded" {
		return nil, fail(http.StatusUnsupportedMediaType, "Unsupported content-type: "+mediaType, nil)
	}
	if charset := strings.ToLower(params["charset"]); charset != "" && charset != "utf-8" && charset != "utf8" {
		return nil, fail(http.StatusUnsupportedMediaType, "Unsupported charset", nil)
	}

	body, err := io.ReadAll(io.LimitReader(req.Body, oauthBodyLimit+1))
	if err != nil {
		return nil, fail(http.StatusBadRequest, "Could not read the request body", err)
	}
	if len(body) > oauthBodyLimit {
		return nil, fail(http.StatusRequestEntityTooLarge, "Payload too large", nil)
	}

	if isJSON {
		var value any
		if err := json.Unmarshal(body, &value); err != nil {
			return nil, fail(http.StatusBadRequest, "Invalid JSON", err)
		}
		object, ok := value.(map[string]any)
		if !ok {
			return nil, fail(http.StatusBadRequest, "Expected object, received "+jsonTypeName(value)+" at body", nil)
		}
		return object, nil
	}

	form, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, fail(http.StatusBadRequest, "Invalid URL-encoded data", err)
	}
	out := make(oauthParams, len(form))
	for name, values := range form {
		out[name] = values[len(values)-1]
	}
	return out, nil
}

func jsonTypeName(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case []any:
		return "array"
	default:
		return "object"
	}
}

// oauthParamCheck reads parameters and collects what is wrong with them, in the
// words of zod, the reference's validator. Clients' developers see them.
type oauthParamCheck struct {
	params oauthParams
	issues []string
	// unparsed is set by an issue that leaves a parameter without a value of
	// the right type, as opposed to one whose value is refused. The reference
	// then also reports on the alternatives to these parameters.
	unparsed bool
}

func (c *oauthParamCheck) refuse(name, message string) {
	c.issues = append(c.issues, message+" at body."+name)
}

func (c *oauthParamCheck) unparseable(name, message string) {
	c.refuse(name, message)
	c.unparsed = true
}

func (c *oauthParamCheck) String() string { return strings.Join(c.issues, "; ") }

// optional returns the string parameter name, or nil if it is absent or
// wrong. Each check returns what is wrong with the value, or "".
func (c *oauthParamCheck) optional(name string, checks ...func(string) string) *string {
	v, ok := c.params[name]
	if !ok {
		return nil
	}
	s, ok := v.(string)
	if !ok {
		c.unparseable(name, "Expected string, received "+jsonTypeName(v))
		return nil
	}
	for _, check := range checks {
		if problem := check(s); problem != "" {
			c.refuse(name, problem)
			return nil
		}
	}
	return &s
}

// required is optional for a parameter that must be there. It returns "" when
// the parameter is absent or wrong.
func (c *oauthParamCheck) required(name string, checks ...func(string) string) string {
	if _, ok := c.params[name]; !ok {
		c.unparseable(name, "Required")
		return ""
	}
	if s := c.optional(name, checks...); s != nil {
		return *s
	}
	return ""
}

// oneOf is optional for a parameter with a fixed set of values.
func (c *oauthParamCheck) oneOf(name string, values ...string) *string {
	v, ok := c.params[name]
	if !ok {
		return nil
	}
	quoted := "'" + strings.Join(values, "' | '") + "'"
	s, ok := v.(string)
	if !ok {
		c.unparseable(name, "Expected "+quoted+", received "+jsonTypeName(v))
		return nil
	}
	if !slices.Contains(values, s) {
		c.unparseable(name, "Invalid enum value. Expected "+quoted+", received '"+s+"'")
		return nil
	}
	return &s
}

func minLength(n int) func(string) string {
	return func(s string) string {
		if len(s) < n {
			return fmt.Sprintf("String must contain at least %d character(s)", n)
		}
		return ""
	}
}

func maxLength(n int) func(string) string {
	return func(s string) string {
		if len(s) > n {
			return fmt.Sprintf("String must contain at most %d character(s)", n)
		}
		return ""
	}
}

func matching(re *regexp.Regexp, problem string) func(string) string {
	return func(s string) string {
		if !re.MatchString(s) {
			return problem
		}
		return ""
	}
}

// readClientCredentials reads the parameters that authenticate the client.
// The error describes what is missing; the caller gives it the endpoint's
// error code. Which of a client's credentials are right is for
// AuthenticateClient to say.
func readClientCredentials(params oauthParams) (provider.AuthenticateClientRequestBase, error) {
	c := &oauthParamCheck{params: params}
	base := provider.AuthenticateClientRequestBase{ClientID: c.required("client_id", minLength(1))}
	if len(c.issues) > 0 {
		description := "Client credentials missing: "
		if c.unparsed {
			// The reference tries each way to authenticate in turn, and
			// reports on them all.
			clientID := c.String()
			if t, _ := params["client_assertion_type"].(string); t != constants.ClientAssertionTypeJwtBearer {
				c.refuse("client_assertion_type", fmt.Sprintf("Invalid literal value, expected %q", constants.ClientAssertionTypeJwtBearer))
			}
			if _, ok := params["client_assertion"]; !ok {
				c.refuse("client_assertion", "Required")
			}
			description += c.String() + ", or " + clientID
			if _, ok := params["client_secret"]; !ok {
				description += "; Required at body.client_secret"
			}
			return base, errors.New(description + ", or " + clientID)
		}
		return base, errors.New(description + c.String())
	}
	// A credential of the wrong type is as good as none.
	base.ClientAssertionType = (&oauthParamCheck{params: params}).optional("client_assertion_type")
	base.ClientAssertion = (&oauthParamCheck{params: params}).optional("client_assertion")
	return base, nil
}
