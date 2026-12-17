package lexicon

import (
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/haileyok/cocoon/internal/jsonscan"
	"github.com/jcalabro/atmos"
)

// These are the string formats that the reference judges otherwise than atmos.

// isATURI is the reference's at-uri: what atmos parses, then perhaps a
// fragment.
func isATURI(s string) bool {
	uri, ok := cutFragment(s)
	return ok && valid(atmos.ParseATURI)(uri)
}

// isSpaceRef is the reference's space-ref, which may have a fragment too.
func isSpaceRef(s string) bool {
	ref, ok := cutFragment(s)
	return ok && valid(atmos.ParseSpaceRef)(ref)
}

// cutFragment cuts the fragment off an at-uri. It reports false if there is
// one and it is not a JSON pointer, or if the whole is too long.
func cutFragment(s string) (string, bool) {
	uri, fragment, found := strings.Cut(s, "#")
	if !found {
		return s, true
	}
	if len(s) > 8192 || !strings.HasPrefix(fragment, "/") {
		return "", false
	}
	for i := range len(fragment) {
		if c := fragment[i]; !isAlnum(c) && strings.IndexByte("._~:@!$&')(*+,;=%[]/-", c) < 0 {
			return "", false
		}
	}
	decoded, err := url.PathUnescape(fragment)
	return uri, err == nil && utf8.ValidString(decoded)
}

func isAlnum(c byte) bool { return isLetter(c) || jsonscan.IsDigit(c) }
func isLetter(c byte) bool {
	c |= 0x20
	return 'a' <= c && c <= 'z'
}

// grandfathered are the language tags of RFC 5646 that don't follow its
// grammar, or have a meaning of their own.
var grandfathered = map[string]bool{
	"en-GB-oed": true, "i-ami": true, "i-bnn": true, "i-default": true, "i-enochian": true, "i-hak": true,
	"i-klingon": true, "i-lux": true, "i-mingo": true, "i-navajo": true, "i-pwn": true, "i-tao": true,
	"i-tay": true, "i-tsu": true, "sgn-BE-FR": true, "sgn-BE-NL": true, "sgn-CH-DE": true, "art-lojban": true,
	"cel-gaulish": true, "no-bok": true, "no-nyn": true, "zh-guoyu": true, "zh-hakka": true, "zh-min": true,
	"zh-min-nan": true, "zh-xiang": true,
}

// isLanguage is the reference's parseLanguageString: a BCP 47 tag whose
// language is two or three lower-case letters, and which repeats no variant and
// no extension.
func isLanguage(s string) bool {
	if grandfathered[s] {
		return true
	}
	tags := strings.Split(s, "-")
	// next takes the next subtag if ok accepts it. No two kinds of subtag that
	// may follow each other look alike, so there is nothing to backtrack to.
	next := func(ok func(string) bool) bool {
		if len(tags) == 0 || !ok(tags[0]) {
			return false
		}
		tags = tags[1:]
		return true
	}
	if !strings.EqualFold(tags[0], "x") {
		if !next(isPrimaryLanguage) {
			return false
		}
		for n := 0; n < 3 && next(isExtLang); n++ {
		}
		next(isScript)
		next(isRegion)
		seen := map[string]bool{}
		for len(tags) > 0 {
			tag := strings.ToLower(tags[0])
			if !next(isVariant) {
				break
			}
			if seen[tag] {
				return false
			}
			seen[tag] = true
		}
		for len(tags) > 0 {
			// One character, so never equal to a variant.
			tag := strings.ToLower(tags[0])
			if !next(isSingleton) {
				break
			}
			if seen[tag] || !next(isExtension) {
				return false
			}
			seen[tag] = true
			for next(isExtension) {
			}
		}
	}
	if len(tags) == 0 {
		return true
	}
	// Private use, to the end.
	if !strings.EqualFold(tags[0], "x") || len(tags) == 1 {
		return false
	}
	for _, tag := range tags[1:] {
		if !isSubtag(tag, 1, 8, isAlnum) {
			return false
		}
	}
	return true
}

func isSubtag(s string, shortest, longest int, is func(byte) bool) bool {
	for i := range len(s) {
		if !is(s[i]) {
			return false
		}
	}
	return shortest <= len(s) && len(s) <= longest
}

func isPrimaryLanguage(s string) bool {
	return isSubtag(s, 2, 3, func(c byte) bool { return 'a' <= c && c <= 'z' })
}
func isExtLang(s string) bool { return isSubtag(s, 3, 3, isLetter) }
func isScript(s string) bool  { return isSubtag(s, 4, 4, isLetter) }
func isRegion(s string) bool {
	return isSubtag(s, 2, 2, isLetter) || isSubtag(s, 3, 3, jsonscan.IsDigit)
}
func isVariant(s string) bool {
	return isSubtag(s, 5, 8, isAlnum) || isSubtag(s, 4, 4, isAlnum) && jsonscan.IsDigit(s[0])
}
func isSingleton(s string) bool { return isSubtag(s, 1, 1, isAlnum) && s != "x" && s != "X" }
func isExtension(s string) bool { return isSubtag(s, 2, 8, isAlnum) }
