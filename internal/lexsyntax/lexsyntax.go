// Package lexsyntax validates the Lexicon string formats whose atmos parsers
// accept a different set of inputs than the indigo parsers cocoon used
// before: "uri" and "language". It keeps indigo's rules exactly, so that
// moving off indigo does not change which space policies and space types
// cocoon accepts. internal/atmoscompat checks it against indigo.
package lexsyntax

import (
	"errors"
	"regexp"
)

var (
	uriRegex  = regexp.MustCompile(`^[a-z][a-z.-]{0,80}:[[:graph:]]+$`)
	langRegex = regexp.MustCompile(`^(i|[a-z]{2,3})(-[a-zA-Z0-9]+)*$`)
)

// ValidURI reports whether s is a Lexicon "uri" string: a lower-case scheme,
// a colon, and printable ASCII, at most 8192 bytes.
func ValidURI(s string) error {
	if s == "" {
		return errors.New("expected URI, got empty string")
	}
	if len(s) > 8192 {
		return errors.New("URI is too long (8192 chars max)")
	}
	if !uriRegex.MatchString(s) {
		return errors.New("URI syntax didn't validate via regex")
	}
	return nil
}

// ValidLanguage reports whether s is a Lexicon "language" string: a naive
// BCP-47 shape, at most 128 bytes.
func ValidLanguage(s string) error {
	if s == "" {
		return errors.New("expected language code, got empty string")
	}
	if len(s) > 128 {
		return errors.New("Language is too long (128 chars max)")
	}
	if !langRegex.MatchString(s) {
		return errors.New("Language syntax didn't validate via regex")
	}
	return nil
}
