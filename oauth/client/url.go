package client

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

// webURL is an http or https URL, parsed as the reference parses one: the WHATWG
// way, which is also how browsers read the redirect URIs we send them to.
// net/url keeps the case of the host, a default port and dot segments, so URLs it
// reads as different can be the same one.
type webURL struct {
	scheme      string // "http" or "https"
	credentials string // as written
	host        string // lowercase ASCII; an IPv6 address has its brackets
	port        string // empty for the scheme's default
	path        string // normalised
	rawPath     string // as written
	query       string // with its "?", or empty
	fragment    string // with its "#", or empty
}

func (u *webURL) origin() string {
	if u.port == "" {
		return u.scheme + "://" + u.host
	}
	return u.scheme + "://" + u.host + ":" + u.port
}

// href is the normalised URL, without any credentials.
func (u *webURL) href() string { return u.origin() + u.path + u.query + u.fragment }

func (u *webURL) isIP() bool {
	_, err := netip.ParseAddr(strings.Trim(u.host, "[]"))
	return err == nil
}

var errInvalidURL = errors.New("invalid URL")

// parseWebURL parses a URL that starts with "http://" or "https://". It refuses
// two things WHATWG repairs: an IPv4 address in any but the usual form, such as
// 2130706433 for 127.0.0.1, and extra slashes before the host. It also refuses
// an internationalised host of more than maxConvertedHost characters.
func parseWebURL(raw string) (*webURL, error) {
	raw = strings.TrimFunc(raw, func(r rune) bool { return r <= ' ' })
	raw = strings.NewReplacer("\t", "", "\n", "", "\r", "").Replace(raw)

	u := &webURL{}
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok || (scheme != "http" && scheme != "https") {
		return nil, errInvalidURL
	}
	u.scheme = scheme

	// A "?" or "#" with nothing after it stays in the normal form.
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest, u.fragment = rest[:i], "#"+percentEncode(rest[i+1:], "\"<>`")
	}
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		rest, u.query = rest[:i], "?"+percentEncode(rest[i+1:], "\"#<>'")
	}

	authority := rest
	if i := strings.IndexAny(rest, `/\`); i >= 0 {
		authority = rest[:i]
		u.path = rest[i:]
	}
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		u.rawPath = rest[i:]
	}
	u.path = normalisePath(u.path)

	if i := strings.LastIndexByte(authority, '@'); i >= 0 {
		if authority[:i] != ":" {
			u.credentials = authority[:i]
		}
		authority = authority[i+1:]
	}

	host, port := authority, ""
	if i := strings.LastIndexByte(authority, ':'); i > strings.LastIndexByte(authority, ']') {
		host, port = authority[:i], authority[i+1:]
	}
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return nil, errInvalidURL
		}
		if !(scheme == "https" && n == 443) && !(scheme == "http" && n == 80) {
			u.port = strconv.FormatUint(n, 10)
		}
	}
	var err error
	u.host, err = parseHost(host)
	return u, err
}

// maxConvertedHost is how many characters a host may have if its ASCII form has to
// be worked out, which takes time that grows with the square of its length. DNS
// allows 253 in the ASCII form, and that is the longer one, unless the name is
// written with characters that the conversion merges or drops. Node takes 16 KiB.
const maxConvertedHost = 253

func parseHost(host string) (string, error) {
	if strings.HasPrefix(host, "[") {
		addr, err := netip.ParseAddr(strings.TrimSuffix(host[1:], "]"))
		if err != nil || !strings.HasSuffix(host, "]") || !addr.Is6() || addr.Zone() != "" {
			return "", errInvalidURL
		}
		if addr.Is4In6() { // netip ends these in a dotted address
			b := addr.As16()
			return fmt.Sprintf("[::ffff:%x:%x]", binary.BigEndian.Uint16(b[12:]), binary.BigEndian.Uint16(b[14:])), nil
		}
		return "[" + addr.String() + "]", nil
	}

	host, err := url.PathUnescape(host)
	if err != nil {
		return "", errInvalidURL
	}
	host = strings.ToLower(host)
	if strings.Contains(host, "xn--") || strings.IndexFunc(host, func(r rune) bool { return r > '~' }) >= 0 {
		if utf8.RuneCountInString(host) > maxConvertedHost {
			return "", errInvalidURL
		}
		profile := idna.New(idna.MapForLookup(), idna.Transitional(false), idna.StrictDomainName(false), idna.CheckHyphens(false), idna.VerifyDNSLength(false))
		if host, err = profile.ToASCII(host); err != nil {
			return "", errInvalidURL
		}
	}
	if host == "" || strings.ContainsAny(host, "#/:<>?@[\\]^|%") || strings.IndexFunc(host, func(r rune) bool { return r <= ' ' || r > '~' }) >= 0 {
		return "", errInvalidURL
	}

	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	last := labels[len(labels)-1]
	if strings.Trim(last, "0123456789") == "" && last != "" || isHexNumber(last) {
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return "", errInvalidURL
		}
		return addr.String(), nil
	}
	return host, nil
}

func isHexNumber(s string) bool {
	hex, ok := strings.CutPrefix(s, "0x")
	return ok && strings.Trim(hex, "0123456789abcdef") == ""
}

// normalisePath resolves dot segments, turns backslashes into slashes, and
// escapes what may not appear in a path.
func normalisePath(path string) string {
	var segments []string
	if path != "" {
		segments = strings.Split(strings.ReplaceAll(path[1:], `\`, "/"), "/")
	}
	out := []string{}
	for i, segment := range segments {
		last := i == len(segments)-1
		switch strings.ReplaceAll(strings.ToLower(segment), "%2e", ".") {
		case ".":
			if last {
				out = append(out, "")
			}
		case "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
			if last {
				out = append(out, "")
			}
		default:
			out = append(out, percentEncode(segment, "\"#<>?^`{}"))
		}
	}
	return "/" + strings.Join(out, "/")
}

// percentEncode escapes space, control and non-ASCII characters, and those in
// set. It leaves existing escapes alone, even malformed ones.
func percentEncode(s, set string) string {
	var b strings.Builder
	for _, c := range []byte(strings.ToValidUTF8(s, "\uFFFD")) {
		if c <= ' ' || c > '~' || strings.IndexByte(set, c) >= 0 {
			b.WriteString("%" + strings.ToUpper(strconv.FormatUint(uint64(c)+0x100, 16)[1:]))
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}
