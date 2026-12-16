package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/haileyok/cocoon/oauth/scopes"
)

// validateRequestedScopes parses the requested scope string and rejects any
// syntactically-invalid scope. Each `include:<nsid>` is resolved against the
// permission-set resolver; an include that does not resolve to a real
// permission-set lexicon is rejected. When no resolver is configured, include
// resolution is skipped (parsing/syntactic validation still applies).
//
// Every concrete space type a scope names, directly or through an include:
// set, must resolve to a valid space type declaration, as the reference
// requires before it shows the consent screen: the declaration's name is what
// the user is asked to approve, and a bare grant takes its collections from it.
func (s *Server) validateRequestedScopes(ctx context.Context, scope string) error {
	parsed, err := scopes.ParseList(scope)
	if err != nil {
		return err
	}

	spaceTypes := map[string]bool{}
	for _, sc := range parsed {
		switch sc.Resource {
		case scopes.ResourceSpace:
			if sc.Space != nil {
				spaceTypes[sc.Space.Type] = true
			}
		case scopes.ResourceInclude:
			if s.scopeResolver == nil {
				continue
			}
			ps, err := s.scopeResolver.ResolvePermissionSet(ctx, sc.Nsid)
			if err == nil && ps == nil {
				err = errors.New("empty permission set")
			}
			if err != nil {
				return fmt.Errorf("include scope %q could not be resolved: %w", sc.Raw, err)
			}
			if sr, ok := s.scopeResolver.(scopes.SpacePermissionSetResolver); ok {
				// Issuance fails on this too, after the code is consumed;
				// fail here instead, before the user is sent to consent.
				perms, err := sr.ResolveSpacePermissions(ctx, sc.Nsid)
				if err != nil {
					return fmt.Errorf("include scope %q space permissions could not be resolved: %w", sc.Raw, err)
				}
				for _, p := range perms {
					spaceTypes[p.Type] = true
				}
			}
		}
	}

	return s.validateSpaceTypes(ctx, spaceTypes)
}

// validateSpaceTypes checks that each concrete space type resolves to a valid
// declaration. A wildcard type has no declaration to resolve. When no
// resolver is configured there is nothing to check against.
func (s *Server) validateSpaceTypes(ctx context.Context, types map[string]bool) error {
	r := s.spaceTypeResolver()
	if r == nil {
		return nil
	}
	names := make([]string, 0, len(types))
	for t := range types {
		if t != "*" {
			names = append(names, t)
		}
	}
	sort.Strings(names)
	for _, t := range names {
		if _, err := r.ResolveSpaceCollections(ctx, t); err != nil {
			return fmt.Errorf("space type %q declaration could not be retrieved: %w", t, err)
		}
	}
	return nil
}

// checkDeclaredScopes rejects a request for any scope the client doesn't
// declare in its metadata, as the reference's Client.validateRequest does
// (bluesky-social/atproto packages/oauth/oauth-provider/src/client/client.ts):
// each space-separated requested value must appear verbatim in the declared
// list.
func checkDeclaredScopes(requested, declared string) error {
	if declared == "" {
		return errors.New("client has no declared scopes in its metadata")
	}
	declaredScopes := strings.Split(declared, " ")
	for _, sc := range strings.Split(requested, " ") {
		if !slices.Contains(declaredScopes, sc) {
			return fmt.Errorf("scope %q is not declared in the client metadata", sc)
		}
	}
	return nil
}
