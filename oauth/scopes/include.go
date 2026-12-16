package scopes

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/haileyok/cocoon/internal/lexschema"
	"github.com/jcalabro/atmos"
)

// IncludedScopes returns the repo: and rpc: scopes an include: scope grants
// from its resolved permission set. It ports the reference IncludeScope
// (bluesky-social/atproto packages/oauth/oauth-scopes/src/scopes/include-scope.ts,
// buildPermissions, parseLexPermission and isAllowedPermission):
//
//   - every collection and lxm must sit under the namespace authority of the
//     include's NSID (everything up to its last dot); "*" never does, so a
//     set can't grant repo:* or rpc:*;
//   - one name outside that authority drops the whole permission;
//   - an rpc permission may only use aud "*", or inherit the include's own
//     aud with inheritAud; any other aud drops the permission;
//   - a permission that doesn't parse, including one with keys its resource
//     doesn't take, is dropped.
//
// Space permissions are handled by SpacePermissionsFromLexicon, which applies
// the same authority rule.
func IncludedScopes(include *Scope, set *lexschema.SchemaPermissionSet) []string {
	if include == nil || include.Resource != ResourceInclude || set == nil {
		return nil
	}
	// The reference's include: parser requires aud to be an absolute DID
	// reference; an include it can't parse expands to nothing. (Parse
	// already rejects one; this guards a hand-built Scope.)
	if include.Aud != "" && !isAtprotoDidRefAbsolute(include.Aud) {
		return nil
	}
	var out []string
	for _, perm := range set.Permissions {
		out = append(out, includedPermission(include, perm)...)
	}
	return out
}

func includedPermission(include *Scope, perm lexschema.SchemaPermission) []string {
	// The reference parser rejects any key its resource doesn't define.
	if perm.Description != nil {
		return nil
	}
	switch perm.Resource {
	case ResourceRepo:
		if perm.LXM != nil || perm.Audience != "" || perm.InheritAud {
			return nil
		}
		q := url.Values{"collection": perm.Collection}
		if perm.Action != nil {
			q["action"] = perm.Action
		}
		parsed, err := parseRepoPermission(q)
		if err != nil || !allUnderAuthority(include.Nsid, parsed.Collections) {
			return nil
		}
		out := make([]string, 0, len(parsed.Collections))
		for _, coll := range parsed.Collections {
			if perm.Action == nil {
				out = append(out, "repo:"+coll)
				continue
			}
			for _, act := range perm.Action {
				out = append(out, fmt.Sprintf("repo:%s?action=%s", coll, act))
			}
		}
		return out

	case ResourceRPC:
		if perm.Collection != nil || perm.Action != nil {
			return nil
		}
		// A permission set can't name a specific audience: that would let a
		// set direct the user's credentials at a service of its choosing.
		if perm.Audience != "" && perm.Audience != "*" {
			return nil
		}
		aud := perm.Audience
		if perm.InheritAud {
			// Only an otherwise audience-less permission inherits, and only
			// when the include names an aud; in every other case the
			// reference keeps inheritAud as an unknown key and rejects it.
			if perm.Audience != "" || include.Aud == "" {
				return nil
			}
			aud = include.Aud
		}
		if aud == "" {
			return nil
		}
		parsed, err := parseRPC("", "", false, url.Values{"lxm": perm.LXM, "aud": {aud}})
		if err != nil || !allUnderAuthority(include.Nsid, parsed.Lxm) {
			return nil
		}
		out := make([]string, 0, len(parsed.Lxm))
		for _, lxm := range parsed.Lxm {
			out = append(out, "rpc:"+lxm+"?aud="+escapeAud(aud))
		}
		return out
	}
	return nil
}

func parseRepoPermission(q url.Values) (*Scope, error) {
	// The reference treats an empty list as invalid rather than absent.
	for _, k := range []string{"collection", "action"} {
		if v, ok := q[k]; ok && len(v) == 0 {
			return nil, fmt.Errorf("empty %s", k)
		}
	}
	return parseRepo("", "", false, q)
}

func allUnderAuthority(setNsid string, nsids []string) bool {
	if len(nsids) == 0 {
		return false
	}
	for _, n := range nsids {
		if !isUnderAuthority(setNsid, n) {
			return false
		}
	}
	return true
}

// escapeAud query-escapes an audience for an rpc: scope string, leaving the
// characters a DID reference normally holds (":" and "*") readable.
func escapeAud(aud string) string {
	e := url.QueryEscape(aud)
	return strings.NewReplacer("%3A", ":", "%2A", "*").Replace(e)
}

// isAtprotoDidRefAbsolute reports whether s is a DID with a non-empty
// fragment, e.g. did:web:example.com#service.
func isAtprotoDidRefAbsolute(s string) bool {
	did, fragment, ok := strings.Cut(s, "#")
	if !ok || fragment == "" {
		return false
	}
	_, err := atmos.ParseDID(did)
	return err == nil
}
