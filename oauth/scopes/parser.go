// Package scopes parses and validates atproto OAuth permission scopes
// (proposal 0011-auth-scopes). It models the granular resources (repo, rpc,
// blob, account, identity, include) alongside the legacy static scopes
// (atproto, transition:*), and exposes enough structure for PAR-time validation
// and resource-server enforcement.
package scopes

import (
	"fmt"
	"mime"
	"net/url"
	"strings"

	"github.com/jcalabro/atmos"
)

// Resource identifiers for parsed scopes.
const (
	ResourceRepo       = "repo"
	ResourceRPC        = "rpc"
	ResourceBlob       = "blob"
	ResourceAccount    = "account"
	ResourceIdentity   = "identity"
	ResourceInclude    = "include"
	ResourceAtproto    = "atproto"
	ResourceTransition = "transition"
)

// repoActions are the valid repo write actions.
var repoActions = map[string]bool{"create": true, "update": true, "delete": true}

// transitionValues are the accepted legacy transition scope suffixes.
var transitionValues = map[string]bool{"generic": true, "email": true, "chat.bsky": true}

// Scope is a single parsed scope token. Only the fields relevant to its
// Resource are populated.
type Scope struct {
	Raw      string
	Resource string

	// repo
	Collections []string
	Actions     []string

	// rpc
	Lxm []string
	Aud string

	// blob
	Accept []string

	// account / identity
	Attr   string
	Action string

	// include
	Nsid string

	// transition:<value>
	Transition string

	// space
	Space *SpacePermission
}

// ParseList splits a space-delimited scope string and parses each token. It
// returns an error on the first token that fails to parse.
func ParseList(scope string) ([]*Scope, error) {
	fields := strings.Fields(scope)
	out := make([]*Scope, 0, len(fields))
	for _, f := range fields {
		s, err := Parse(f)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// Parse parses a single scope token, returning an error if it is syntactically
// invalid or uses a disallowed wildcard combination.
func Parse(raw string) (*Scope, error) {
	if raw == "" {
		return nil, fmt.Errorf("empty scope")
	}

	if raw == ResourceAtproto {
		return &Scope{Raw: raw, Resource: ResourceAtproto}, nil
	}

	if isScopeFor(raw, ResourceSpace) {
		p := ParseSpacePermission(raw)
		if p == nil {
			return nil, fmt.Errorf("invalid space scope %q", raw)
		}
		return &Scope{Raw: raw, Resource: ResourceSpace, Space: p}, nil
	}

	left := raw
	query := ""
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		left, query = raw[:i], raw[i+1:]
	}

	resource := left
	positional := ""
	hasPositional := false
	if i := strings.IndexByte(left, ':'); i >= 0 {
		resource = left[:i]
		hasPositional = true
		var err error
		if positional, err = url.PathUnescape(left[i+1:]); err != nil {
			return nil, fmt.Errorf("invalid percent encoding in scope %q: %w", raw, err)
		}
	}

	if resource == ResourceTransition {
		if !hasPositional || positional == "" {
			return nil, fmt.Errorf("transition scope %q is missing a value", raw)
		}
		if query != "" {
			return nil, fmt.Errorf("transition scope %q must not have parameters", raw)
		}
		if !transitionValues[positional] {
			return nil, fmt.Errorf("unknown transition scope %q", raw)
		}
		return &Scope{Raw: raw, Resource: ResourceTransition, Transition: positional}, nil
	}

	params, err := url.ParseQuery(query)
	if err != nil {
		return nil, fmt.Errorf("invalid scope parameters in %q: %w", raw, err)
	}

	switch resource {
	case ResourceRepo:
		return parseRepo(raw, positional, hasPositional, params)
	case ResourceRPC:
		return parseRPC(raw, positional, hasPositional, params)
	case ResourceBlob:
		return parseBlob(raw, positional, hasPositional, params)
	case ResourceAccount:
		return parseAccount(raw, positional, hasPositional, params)
	case ResourceIdentity:
		return parseIdentity(raw, positional, hasPositional, params)
	case ResourceInclude:
		return parseInclude(raw, positional, hasPositional, params)
	default:
		return nil, fmt.Errorf("unknown scope resource %q", resource)
	}
}

func parseRepo(raw, positional string, hasPositional bool, params url.Values) (*Scope, error) {
	var collections []string
	if hasPositional && positional != "" {
		collections = append(collections, positional)
	}
	collections = append(collections, params["collection"]...)
	if len(collections) == 0 {
		return nil, fmt.Errorf("repo scope %q requires a collection", raw)
	}
	for _, c := range collections {
		if c == "*" {
			continue
		}
		if _, err := atmos.ParseNSID(c); err != nil {
			return nil, fmt.Errorf("repo scope %q has invalid collection %q: %w", raw, c, err)
		}
	}

	actions := params["action"]
	for _, a := range actions {
		if a == "*" {
			return nil, fmt.Errorf("repo scope %q must not use action=*", raw)
		}
		if !repoActions[a] {
			return nil, fmt.Errorf("repo scope %q has invalid action %q", raw, a)
		}
	}
	if len(actions) == 0 {
		actions = []string{"create", "update", "delete"}
	}

	return &Scope{Raw: raw, Resource: ResourceRepo, Collections: collections, Actions: actions}, nil
}

func parseRPC(raw, positional string, hasPositional bool, params url.Values) (*Scope, error) {
	var lxm []string
	if hasPositional && positional != "" {
		lxm = append(lxm, positional)
	}
	lxm = append(lxm, params["lxm"]...)
	if len(lxm) == 0 {
		return nil, fmt.Errorf("rpc scope %q requires an lxm", raw)
	}
	hasWildcardLxm := false
	for _, l := range lxm {
		if l == "*" {
			hasWildcardLxm = true
			continue
		}
		if _, err := atmos.ParseNSID(l); err != nil {
			return nil, fmt.Errorf("rpc scope %q has invalid lxm %q: %w", raw, l, err)
		}
	}

	aud := params.Get("aud")
	if aud == "" {
		return nil, fmt.Errorf("rpc scope %q requires an aud", raw)
	}
	if hasWildcardLxm && aud == "*" {
		return nil, fmt.Errorf("rpc scope %q must not use both lxm=* and aud=*", raw)
	}

	return &Scope{Raw: raw, Resource: ResourceRPC, Lxm: lxm, Aud: aud}, nil
}

func parseBlob(raw, positional string, hasPositional bool, params url.Values) (*Scope, error) {
	var accept []string
	if hasPositional && positional != "" {
		accept = append(accept, positional)
	}
	accept = append(accept, params["accept"]...)
	if len(accept) == 0 {
		return nil, fmt.Errorf("blob scope %q requires an accept pattern", raw)
	}
	for i, pattern := range accept {
		normalized, err := normalizeMIMEPattern(pattern)
		if err != nil {
			return nil, fmt.Errorf("blob scope %q has invalid accept pattern %q: %w", raw, pattern, err)
		}
		accept[i] = normalized
	}
	return &Scope{Raw: raw, Resource: ResourceBlob, Accept: accept}, nil
}

func normalizeMIMEPattern(pattern string) (string, error) {
	mediaType, params, err := mime.ParseMediaType(pattern)
	if err != nil {
		return "", err
	}
	if len(params) != 0 {
		return "", fmt.Errorf("parameters are not allowed")
	}

	parts := strings.Split(mediaType, "/")
	if len(parts) != 2 {
		return "", fmt.Errorf("must contain one type/subtype separator")
	}
	if strings.Contains(mediaType, "*") && mediaType != "*/*" {
		if parts[1] != "*" || strings.Contains(parts[0], "*") {
			return "", fmt.Errorf("wildcards must be type/* or */*")
		}
	}
	return strings.ToLower(mediaType), nil
}

func resolveAttr(resource, raw, positional string, hasPositional bool, params url.Values) (string, error) {
	named := params["attr"]
	if hasPositional && positional != "" {
		if len(named) > 0 {
			return "", fmt.Errorf("%s scope %q must not specify attr both positionally and as a parameter", resource, raw)
		}
		return positional, nil
	}
	if len(named) > 1 {
		return "", fmt.Errorf("%s scope %q must specify a single attr", resource, raw)
	}
	if len(named) == 0 || named[0] == "" {
		return "", fmt.Errorf("%s scope %q requires an attribute", resource, raw)
	}
	return named[0], nil
}

func parseAccount(raw, positional string, hasPositional bool, params url.Values) (*Scope, error) {
	attr, err := resolveAttr(ResourceAccount, raw, positional, hasPositional, params)
	if err != nil {
		return nil, err
	}
	if attr != "email" && attr != "repo" && attr != "status" {
		return nil, fmt.Errorf("account scope %q has invalid attribute %q", raw, attr)
	}
	// action may be repeated; manage includes read.
	action := "read"
	for _, a := range params["action"] {
		switch a {
		case "", "read":
		case "manage":
			action = "manage"
		default:
			return nil, fmt.Errorf("account scope %q has invalid action %q", raw, a)
		}
	}
	return &Scope{Raw: raw, Resource: ResourceAccount, Attr: attr, Action: action}, nil
}

func parseIdentity(raw, positional string, hasPositional bool, params url.Values) (*Scope, error) {
	attr, err := resolveAttr(ResourceIdentity, raw, positional, hasPositional, params)
	if err != nil {
		return nil, err
	}
	if attr != "handle" && attr != "*" {
		return nil, fmt.Errorf("identity scope %q has invalid attribute %q", raw, attr)
	}
	return &Scope{Raw: raw, Resource: ResourceIdentity, Attr: attr}, nil
}

func parseInclude(raw, positional string, hasPositional bool, params url.Values) (*Scope, error) {
	nsid := positional
	if named, ok := params["nsid"]; ok {
		if hasPositional || len(named) != 1 {
			return nil, fmt.Errorf("include scope %q must specify a single nsid", raw)
		}
		nsid = named[0]
	}
	if nsid == "" {
		return nil, fmt.Errorf("include scope %q requires an nsid", raw)
	}
	if _, err := atmos.ParseNSID(nsid); err != nil {
		return nil, fmt.Errorf("include scope %q has invalid nsid %q: %w", raw, nsid, err)
	}
	// As in the reference, aud is the only other parameter, given at most
	// once, and names a service: a DID with a fragment.
	for k, v := range params {
		if k == "nsid" {
			continue
		}
		if k != "aud" {
			return nil, fmt.Errorf("include scope %q has unknown parameter %q", raw, k)
		}
		if len(v) != 1 {
			return nil, fmt.Errorf("include scope %q repeats aud", raw)
		}
	}
	aud := params.Get("aud")
	if _, ok := params["aud"]; ok && !isAtprotoDidRefAbsolute(aud) {
		return nil, fmt.Errorf("include scope %q has invalid aud %q", raw, aud)
	}
	return &Scope{Raw: raw, Resource: ResourceInclude, Nsid: nsid, Aud: aud}, nil
}

// AllowsRepoWrite reports whether this scope grants the given repo write action
// on the given collection. Non-repo scopes always return false.
func (s *Scope) AllowsRepoWrite(collection, action string) bool {
	if s.Resource != ResourceRepo {
		return false
	}
	hasAction := false
	for _, a := range s.Actions {
		if a == action {
			hasAction = true
			break
		}
	}
	if !hasAction {
		return false
	}
	for _, c := range s.Collections {
		if c == "*" || c == collection {
			return true
		}
	}
	return false
}

// AllowsAccount checks attribute access; manage implies read.
func (s *Scope) AllowsAccount(attr, action string) bool {
	if s == nil || s.Resource != ResourceAccount || s.Attr != attr {
		return false
	}
	return s.Action == action || (s.Action == "manage" && action == "read")
}

// AllowsIdentity checks attribute access, including identity:*.
func (s *Scope) AllowsIdentity(attr string) bool {
	return s != nil && s.Resource == ResourceIdentity && (s.Attr == "*" || s.Attr == attr)
}

// AllowsBlob reports whether this scope accepts a concrete MIME type.
func (s *Scope) AllowsBlob(mediaType string) bool {
	if s == nil || s.Resource != ResourceBlob {
		return false
	}
	normalized, err := normalizeMIMEPattern(mediaType)
	if err != nil || strings.Contains(normalized, "*") {
		return false
	}
	typeName := strings.SplitN(normalized, "/", 2)[0]
	for _, pattern := range s.Accept {
		if pattern == "*/*" || pattern == normalized || pattern == typeName+"/*" {
			return true
		}
	}
	return false
}
