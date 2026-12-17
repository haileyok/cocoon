package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/haileyok/cocoon/identity"
	"github.com/haileyok/cocoon/internal/helpers"
	"github.com/labstack/echo/v4"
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

type handleError struct {
	code, message string
	serverError   bool
}

func (e *handleError) respond(c echo.Context) error {
	if e.serverError {
		return helpers.ServerError(c, nil)
	}
	return c.JSON(400, map[string]string{"error": e.code, "message": e.message})
}

// normalizeAndValidateHandle runs the reference PDS's handle checks. A handle
// off the handle domains needs an existing did that it already resolves to.
func (s *Server) normalizeAndValidateHandle(ctx context.Context, handle, did string) (string, *handleError) {
	parsed, err := syntax.ParseHandle(strings.TrimSpace(handle))
	if err != nil {
		return "", &handleError{code: "InvalidHandle", message: "Invalid handle"}
	}
	normalized := parsed.Normalize()
	if !normalized.AllowedTLD() {
		return "", &handleError{code: "InvalidHandle", message: "Handle TLD is invalid or disallowed"}
	}
	h := normalized.String()
	if h == strings.ToLower(s.config.Hostname) {
		// The hostname can sit under a handle domain, but it names the PDS.
		return "", &handleError{code: "InvalidHandle", message: "Reserved handle"}
	}

	for _, d := range s.handleDomains() {
		if !strings.HasSuffix(h, d) {
			continue
		}
		name := strings.TrimSuffix(h, d)
		switch {
		case strings.Contains(name, "."):
			return "", &handleError{code: "InvalidHandle", message: "Invalid characters in handle"}
		case len(name) < 3:
			return "", &handleError{code: "InvalidHandle", message: "Handle too short"}
		case len(name) > 18:
			return "", &handleError{code: "InvalidHandle", message: "Handle too long"}
		}
		return h, nil
	}

	if did == "" {
		return "", &handleError{code: "UnsupportedDomain", message: "Not a supported handle domain"}
	}
	resolved, err := s.passport.ResolveHandle(ctx, h)
	if err != nil {
		if errors.Is(err, identity.ErrHandleNotFound) {
			if s.logger != nil {
				s.logger.With("name", "normalizeAndValidateHandle").Debug("handle does not resolve", "handle", h, "error", err)
			}
			return "", &handleError{code: "InvalidRequest", message: "External handle did not resolve to DID"}
		}
		if s.logger != nil {
			s.logger.With("name", "normalizeAndValidateHandle").Error("error resolving handle", "handle", h, "error", err)
		}
		return "", &handleError{serverError: true}
	}
	if resolved != did {
		return "", &handleError{code: "InvalidRequest", message: "External handle did not resolve to DID"}
	}
	return h, nil
}
