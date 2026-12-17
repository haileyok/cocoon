package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/handles"
	"github.com/haileyok/cocoon/internal/xrpc"
	"github.com/jcalabro/atmos"
)

// handleDomainsFor normalizes the configured handle domains, defaulting to
// "."+hostname. Each one has to start with a dot.
func handleDomainsFor(hostname string, configured []string) ([]string, error) {
	var domains []string
	for _, d := range configured {
		d = strings.ToLower(strings.TrimSpace(d))
		if len(d) < 2 || !strings.HasPrefix(d, ".") {
			return nil, fmt.Errorf("invalid handle domain %q: each handle domain starts with a dot, like .example.com", d)
		}
		domains = append(domains, d)
	}
	if len(domains) == 0 {
		domains = []string{"." + strings.ToLower(hostname)}
	}
	return domains, nil
}

func (s *Server) handleDomains() []string {
	if len(s.config.HandleDomains) > 0 {
		return s.config.HandleDomains
	}
	return []string{"." + s.config.Hostname}
}

// isServiceSubdomain reports whether handle is a subdomain under one of the handle domains.
func (s *Server) isServiceSubdomain(handle string) bool {
	for _, d := range s.handleDomains() {
		if len(handle) > len(d) && strings.HasSuffix(handle, d) {
			return true
		}
	}
	return false
}

// isServiceHandle reports whether handle is on one of the handle domains.
func (s *Server) isServiceHandle(handle string) bool {
	for _, d := range s.handleDomains() {
		if (len(handle) > len(d) && strings.HasSuffix(handle, d)) || handle == d[1:] {
			return true
		}
	}
	return false
}

func errInvalidHandle(message string) error {
	return xrpc.NewError(http.StatusBadRequest, "InvalidHandle", message)
}

// normalizeAndValidateHandle runs the reference PDS's checks of a handle that
// an account asks for (account-manager.ts, handle/index.ts), and returns it in
// lower case. A handle off the handle domains needs an existing did that it
// already resolves to. keep is the handle the account has, if any: it stays
// valid although names like it are no longer given out.
func (s *Server) normalizeAndValidateHandle(ctx context.Context, handle, did, keep string) (string, error) {
	parsed, err := atmos.ParseHandle(handle)
	if err != nil {
		return "", errInvalidHandle("Invalid handle")
	}
	normalized := parsed.Normalize()
	if !normalized.AllowedTLD() {
		return "", errInvalidHandle("Handle TLD is invalid or disallowed")
	}
	h := normalized.String()
	if h != keep && handles.HasSlur(h) {
		return "", errInvalidHandle("Inappropriate language in handle")
	}
	errReserved := xrpc.NewError(http.StatusBadRequest, "HandleNotAvailable", "Reserved handle")
	if h != keep && h == strings.ToLower(s.config.Hostname) {
		// The hostname can sit under a handle domain, but it names the PDS.
		return "", errReserved
	}

	for _, d := range s.handleDomains() {
		name, ok := strings.CutSuffix(h, d)
		if !ok {
			continue
		}
		switch {
		case strings.Contains(name, "."):
			return "", errInvalidHandle("Invalid characters in handle")
		case len(name) < 3:
			return "", errInvalidHandle("Handle too short")
		case len(name) > 18:
			return "", errInvalidHandle("Handle too long")
		case h != keep && handles.Reserved(name):
			return "", errReserved
		}
		return h, nil
	}

	if did == "" {
		return "", xrpc.NewError(http.StatusBadRequest, "UnsupportedDomain", "Not a supported handle domain")
	}
	resolved, err := s.passport.ResolveHandle(ctx, h)
	if err != nil && !errors.Is(err, identity.ErrHandleNotFound) {
		return "", xrpc.ErrInternal(fmt.Errorf("resolving handle %s: %w", h, err))
	}
	if err != nil {
		s.logger.Debug("handle does not resolve", "handle", h, "error", err)
	}
	if err != nil || resolved != did {
		return "", xrpc.ErrInvalidRequest("External handle did not resolve to DID")
	}
	return h, nil
}
