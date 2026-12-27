// Package emailaddr decides which email addresses an account can have, as the
// reference PDS does.
package emailaddr

import (
	_ "embed"
	"regexp"
	"strings"
	"sync"
	"unicode/utf16"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"
)

const (
	maxLength      = 254 // of the address, in UTF-16 code units
	maxLocalBytes  = 64
	maxLabelLength = 63
)

var (
	atomPattern = regexp.MustCompile("^[a-zA-Z0-9_!#$%&'*+\\-/=?^`{|}~]+$")
	// Characters that would change how a URL with the domain in it reads.
	domainBreakers = "@:/\\#!$&'()*+,;=?"
	labelPattern   = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?$`)
	tldPattern     = regexp.MustCompile(`^[a-zA-Z]([a-zA-Z0-9\-]*[a-zA-Z0-9])?$`)

	// The reference converts a domain as a URL's host is (UTS #46, without
	// its length and hyphen rules).
	toASCII = idna.New(
		idna.MapForLookup(), idna.Transitional(false), idna.BidiRule(),
		idna.CheckHyphens(false), idna.StrictDomainName(false), idna.VerifyDNSLength(false),
	)
)

// Valid is isEmailValid of @hapi/address 5 with its default options: one @,
// dot-separated atoms before it, and a domain of two labels or more after it.
// Neither part has to be ASCII. The two disagree only on some malformed
// internationalized domains, where Go's IDNA tables differ from Node's.
func Valid(email string) bool {
	email = norm.NFC.String(email)
	local, domain, ok := strings.Cut(email, "@")
	if !ok || strings.Contains(domain, "@") || len(local) > maxLocalBytes || utf16Length(email) > maxLength {
		return false
	}
	for atom := range strings.SplitSeq(local, ".") {
		ascii := strings.Map(func(r rune) rune {
			if r > 0x7f {
				return 'x'
			}
			return r
		}, atom)
		if !atomPattern.MatchString(ascii) {
			return false
		}
	}
	return validDomain(domain)
}

func validDomain(domain string) bool {
	nonASCII := false
	for _, r := range domain {
		if r <= ' ' || strings.ContainsRune(domainBreakers, r) {
			return false
		}
		nonASCII = nonASCII || r > 0x7f
	}
	if nonASCII {
		// One that doesn't convert stays as it is, and fails below.
		if converted, err := toASCII.ToASCII(domain); err == nil {
			domain = converted
		}
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for i, label := range labels {
		pattern := labelPattern
		if i == len(labels)-1 {
			pattern = tldPattern
		}
		if len(label) > maxLabelLength || !pattern.MatchString(label) {
			return false
		}
	}
	return true
}

func utf16Length(s string) int {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}

// disposableText has one domain per line, from the list in
// disposable-email-domains-js 1.5.0, which the reference uses (CC0), less
// xmail.com: it has permanent mailboxes, and later versions drop it.
//
//go:embed disposable.txt
var disposableText string

var disposable = sync.OnceValue(func() map[string]struct{} {
	domains := strings.Fields(disposableText)
	m := make(map[string]struct{}, len(domains))
	for _, domain := range domains {
		m[domain] = struct{}{}
	}
	return m
})

// Disposable reports whether email is at a service that gives out addresses to
// throw away.
func Disposable(email string) bool {
	domain := email[strings.LastIndexByte(email, '@')+1:]
	_, ok := disposable()[strings.ToLower(strings.TrimSpace(domain))]
	return ok
}
