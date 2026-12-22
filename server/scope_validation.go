package server

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/haileyok/cocoon/oauth/oautherr"
	"github.com/haileyok/cocoon/oauth/scopes"
)

// scopeLookupTime is how long the lookups for one request's scopes may take in all.
// One lookup alone gets half of it, and an ordinary request needs a few.
const scopeLookupTime = time.Minute

// unresolvedLexicon refuses a scope that names a lexicon that could not be
// used. The cause stays in the logs: it can name internal addresses.
func unresolvedLexicon(code, nsid string, cause error) error {
	return oautherr.New(code, "Unable to resolve Lexicon schema "+nsid, cause)
}

// validateRequestedScopes checks that what the requested scopes refer to
// exists. Each `include:<nsid>` must resolve to a real permission-set lexicon.
// When no resolver is configured there is nothing to check against. Scopes
// must already have been filtered by scopes.FilterSupported.
//
// A bare space grant, one that names no collections, takes them from its
// type's declaration when the token is issued. So every concrete space type
// granted bare, directly or through an include: set, must resolve to a valid
// declaration, as the reference requires before it shows the consent screen.
//
// A grant that names its collections takes nothing from the declaration. The
// reference looks it up for the consent screen only and goes on without it
// (getSpacesFromPermissions in bluesky-social/atproto
// packages/oauth/oauth-provider/src/lexicon/lexicon-manager.ts), so it is not
// looked up here: an app whose space type is not published can sign in by
// naming what it writes.
func (s *Server) validateRequestedScopes(ctx context.Context, scope string) error {
	ctx, cancel := context.WithTimeout(ctx, scopeLookupTime)
	defer cancel()
	bareTypes := map[string]bool{}
	for _, raw := range strings.Fields(scope) {
		sc, err := scopes.Parse(raw)
		if err != nil {
			continue // it grants nothing
		}
		switch sc.Resource {
		case scopes.ResourceSpace:
			if sc.Space != nil && !sc.Space.HasCollections() {
				bareTypes[sc.Space.Type] = true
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
				return unresolvedLexicon(invalidScope, sc.Nsid, err)
			}
			if sr, ok := s.scopeResolver.(scopes.SpacePermissionSetResolver); ok {
				// Issuance fails on this too, after the code is consumed;
				// fail here instead, before the user is sent to consent.
				perms, err := sr.ResolveSpacePermissions(ctx, sc.Nsid)
				if err != nil {
					return unresolvedLexicon(invalidScope, sc.Nsid, err)
				}
				// One set at a time, so that their types aren't all in memory at once.
				setTypes := make(map[string]bool, len(perms))
				for _, p := range perms {
					if !p.HasCollections() {
						setTypes[p.Type] = true
					}
				}
				if err := s.validateSpaceTypes(ctx, setTypes); err != nil {
					return err
				}
			}
		}
	}

	return s.validateSpaceTypes(ctx, bareTypes)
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
			return unresolvedLexicon(invalidScope, t, err)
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
		return oautherr.New(invalidScope, "Client has no declared scopes in its metadata", nil)
	}
	declaredScopes := strings.Split(declared, " ")
	for _, sc := range strings.Split(requested, " ") {
		if !slices.Contains(declaredScopes, sc) {
			return oautherr.New(invalidScope, fmt.Sprintf("Scope %q is not declared in the client metadata", sc), nil)
		}
	}
	return nil
}
