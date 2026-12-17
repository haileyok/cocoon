// Package slurs is the reference PDS's check for slurs in names that users
// choose and others see: record keys and handles.
package slurs

import (
	"regexp"
	"strings"
)

var compiled = func() []*regexp.Regexp {
	res := make([]*regexp.Regexp, len(patterns))
	for i, p := range patterns {
		res[i] = regexp.MustCompile(p)
	}
	return res
}()

var separators = strings.NewReplacer(".", "", "-", "", "_", "")

// Has reports whether name, which must be ASCII, holds a slur on the
// reference's list, as written or with its separators taken out.
func Has(name string) bool {
	joined := separators.Replace(name)
	for _, re := range compiled {
		if re.MatchString(name) || joined != name && re.MatchString(joined) {
			return true
		}
	}
	return false
}
