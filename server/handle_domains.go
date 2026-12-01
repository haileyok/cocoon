package server

import (
	"fmt"
	"strings"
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

// isServiceHandle reports whether handle is on one of the handle domains.
func (s *Server) isServiceHandle(handle string) bool {
	for _, d := range s.handleDomains() {
		if strings.HasSuffix(handle, d) || handle == d[1:] {
			return true
		}
	}
	return false
}
