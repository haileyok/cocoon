// Package handles has the reference PDS's lists of handles that nobody can
// choose: names that would pass for the service or for someone well known, and
// slurs.
package handles

import (
	_ "embed"
	"regexp"
	"strings"
	"sync"
)

// reservedText has one name per line, from packages/pds/src/handle/reserved.ts.
//
//go:embed reserved.txt
var reservedText string

var reserved = sync.OnceValue(func() map[string]struct{} {
	names := strings.Fields(reservedText)
	m := make(map[string]struct{}, len(names))
	for _, name := range names {
		m[name] = struct{}{}
	}
	return m
})

// Reserved reports whether name, what precedes the service's handle domain in
// a lower-case handle, is kept from new handles.
func Reserved(name string) bool {
	_, ok := reserved()[name]
	return ok
}

// slurs are the patterns of packages/pds/src/handle/explicit-slurs.ts. Theirs
// also match accented and upper-case letters, which a normalized handle can't
// have, so they are left out here.
var slurs = []*regexp.Regexp{
	regexp.MustCompile(`\bch[1il]nks?\b`),
	regexp.MustCompile(`\bc[0o]{2}ns?\b`),
	regexp.MustCompile(`\bf[4a]g{1,2}([013eilo]t{1,2}(ry|r[1il][3e])?)?s?\b`),
	regexp.MustCompile(`\bk[1ily]k[3e](ry|r[1il][3e])?s*\b`),
	regexp.MustCompile(`\bn[14ailo][gq]{2}(l[3e]t|[3ae]r?|n[0o][gq]|[4a]?)?s?\b`),
	regexp.MustCompile(`n[14ailo][gq]{2}(l[3e]t|[3e]r)s?`),
	regexp.MustCompile(`\btr[4a]+n{1,2}([1il][3e]|y|[3e]r)s?\b`),
}

var joiners = strings.NewReplacer(".", "", "-", "", "_", "")

// HasSlur reports whether a lower-case handle contains a slur, as written or
// with its punctuation taken out.
func HasSlur(handle string) bool {
	joined := joiners.Replace(handle)
	for _, re := range slurs {
		if re.MatchString(handle) || re.MatchString(joined) {
			return true
		}
	}
	return false
}
