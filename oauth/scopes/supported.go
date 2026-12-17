package scopes

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// scopeSyntax is how one resource's scopes may be written: the parameters it
// takes, and which of them may come first, unnamed, after the colon.
type scopeSyntax struct {
	positional string
	params     map[string]paramSyntax
}

type paramSyntax struct {
	required bool
	multiple bool
	valid    func(string) bool
}

func oneOf(values ...string) func(string) bool {
	return func(s string) bool { return slices.Contains(values, s) }
}

// supportedSyntax is the reference's, from each resource's parser in
// packages/oauth/oauth-scopes/src/scopes. Space scopes have their own parser.
var supportedSyntax = map[string]scopeSyntax{
	ResourceRepo: {"collection", map[string]paramSyntax{
		"collection": {required: true, multiple: true, valid: isNSIDOrWildcard},
		"action":     {multiple: true, valid: oneOf("create", "update", "delete")},
	}},
	ResourceRPC: {"lxm", map[string]paramSyntax{
		"lxm": {required: true, multiple: true, valid: isNSIDOrWildcard},
		"aud": {required: true, valid: func(s string) bool { return s == "*" || isServiceRef(s) }},
	}},
	ResourceBlob: {"accept", map[string]paramSyntax{
		"accept": {required: true, multiple: true, valid: isAccept},
	}},
	ResourceAccount: {"attr", map[string]paramSyntax{
		"attr":   {required: true, valid: oneOf("email", "repo", "status")},
		"action": {multiple: true, valid: oneOf("read", "manage")},
	}},
	ResourceIdentity: {"attr", map[string]paramSyntax{
		"attr": {required: true, valid: oneOf("handle", "*")},
	}},
	ResourceInclude: {"nsid", map[string]paramSyntax{
		"nsid": {required: true, valid: isNSID},
		"aud":  {valid: isServiceRef},
	}},
}

// Supported reports whether a new authorization may carry the scope raw: it is
// the reference's isAtprotoOauthScope. The reference drops any other scope
// from a request rather than refuse it, so that an app can ask for scopes a
// server doesn't know yet.
//
// It is stricter than Parse, which reads the scopes of sessions issued before
// this check existed, and must go on honouring them.
func Supported(raw string) bool {
	switch raw {
	case ResourceAtproto, "transition:generic", "transition:email", "transition:chat.bsky":
		return true
	}
	if isScopeFor(raw, ResourceSpace) {
		return ParseSpacePermission(raw) != nil
	}
	left, query, _ := strings.Cut(raw, "?")
	resource, positional, hasPositional := strings.Cut(left, ":")
	syntax, ok := supportedSyntax[resource]
	if !ok {
		return false
	}
	params, err := url.ParseQuery(query)
	if err != nil {
		return false
	}
	if hasPositional {
		if params.Has(syntax.positional) {
			return false
		}
		if positional, err = url.PathUnescape(positional); err != nil {
			return false
		}
		params.Set(syntax.positional, positional)
	}
	for name := range params {
		if _, ok := syntax.params[name]; !ok {
			return false
		}
	}
	for name, p := range syntax.params {
		values := params[name]
		if len(values) == 0 && p.required || len(values) > 1 && !p.multiple {
			return false
		}
		if slices.ContainsFunc(values, func(v string) bool { return !p.valid(v) }) {
			return false
		}
	}
	// Every method at every service is too much for one grant.
	return resource != ResourceRPC || params.Get("aud") != "*" || !slices.Contains(params["lxm"], "*")
}

// FilterSupported returns the scopes in a space-separated list that are
// Supported, each once, in order.
func FilterSupported(scope string) string {
	var out []string
	for _, raw := range strings.Split(scope, " ") {
		if Supported(raw) && !slices.Contains(out, raw) {
			out = append(out, raw)
		}
	}
	return strings.Join(out, " ")
}

func isNSIDOrWildcard(s string) bool { return s == "*" || isNSID(s) }

// isAccept is isAccept in the reference's lib/mime.ts.
func isAccept(s string) bool {
	typ, subtype, ok := strings.Cut(s, "/")
	if !ok || typ == "" || subtype == "" || strings.ContainsAny(subtype, "/") || strings.Contains(s, " ") {
		return false
	}
	return s == "*/*" || !strings.Contains(s, "*") || subtype == "*"
}

// A did:web for atproto has no path, and a port only on localhost.
var serviceRef = regexp.MustCompile(`^did:(plc:[a-z2-7]{24}|web:([A-Za-z0-9._-]+|localhost%3A[0-9]+))#([A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9A-Fa-f]{2})+$`)

// isServiceRef reports whether s names a service in an atproto account's or
// server's DID document, as did:web:example.com#service does.
func isServiceRef(s string) bool { return serviceRef.MatchString(s) }
