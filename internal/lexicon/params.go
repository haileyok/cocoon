package lexicon

import (
	"errors"
	"fmt"
	"math"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/haileyok/cocoon/internal/jsonscan"
)

// Params holds a request's query parameters after they were checked against
// the method's lexicon: present if they are required, of the declared type and
// format, within bounds, and with defaults filled in.
//
// Its accessors take a parameter's name. Asking for one the lexicon does not
// declare, or as another type, is a bug in the handler and panics.
type Params struct {
	m      *Method
	values []paramValue // by property
}

type paramValue struct {
	count int
	s     string // the first value, or a scalar's only one
	n     float64
	rest  []string // the values after it
}

// ParseParams parses a query string. The error's text is the reference's
// message for the caller.
//
// The rules are lex-schema's (params.ts): an empty value counts as absent, an
// integer is digits with an optional minus, a boolean is "true" or "false", a
// repeated scalar is an error, and unknown parameters are ignored.
func (m *Method) ParseParams(query string) (*Params, error) {
	p := &Params{m: m, values: make([]paramValue, len(m.params))}
	for query != "" {
		var pair string
		pair, query, _ = strings.Cut(query, "&")
		name, value, _ := strings.Cut(pair, "=")
		if value == "" || name == "" {
			continue
		}
		name = unescapeQuery(name)
		for i := range m.params {
			if m.params[i].name != name {
				continue
			}
			if is := p.values[i].add(m.params[i].schema, unescapeQuery(value)); is != nil {
				return nil, m.paramsError(is)
			}
			break
		}
	}
	for i := range m.params {
		if is := p.values[i].check(&m.params[i]); is != nil {
			return nil, m.paramsError(is)
		}
	}
	return p, nil
}

func (m *Method) paramsError(is *issue) error {
	return errors.New("Invalid " + m.NSID + " params: " + is.message)
}

// add records a value, refusing one that cannot be of its type.
func (v *paramValue) add(s *schema, value string) *issue {
	if s.typ == typeArray {
		s = s.items
	}
	switch {
	case s.typ == typeInteger:
		n, ok := parseInteger(value)
		if !ok {
			return issueType("integer", previewString(value))
		}
		if v.count == 0 {
			v.n = n
		}
	case s.typ == typeBoolean:
		if value != "true" && value != "false" {
			return issueType("boolean", previewString(value))
		}
	case s.enum != nil:
		if is := s.checkEnum(string(jsonscan.AppendString(nil, value)), previewString(value)); is != nil {
			return is
		}
	}
	if v.count == 0 {
		v.s = value
	} else {
		v.rest = append(v.rest, value)
	}
	v.count++
	return nil
}

// parseInteger takes what matches /^-?\d+$/.
func parseInteger(s string) (float64, bool) {
	digits := strings.TrimPrefix(s, "-")
	if digits == "" {
		return 0, false
	}
	for i := range len(digits) {
		if !jsonscan.IsDigit(digits[i]) {
			return 0, false
		}
	}
	return jsonscan.Number([]byte(s)), true
}

func (v *paramValue) check(p *property) *issue {
	s := p.schema
	if v.count == 0 {
		switch {
		case s.def != nil:
			v.setDefault(s)
		case p.required:
			return issueRequired(p.name)
		}
		return nil
	}
	if s.typ == typeArray {
		if is := s.checkLength("array", v.count); is != nil {
			return is
		}
		if is := s.items.checkParam(v.s, v.n); is != nil {
			return is
		}
		for _, r := range v.rest {
			n := 0.0
			if s.items.typ == typeInteger {
				n, _ = parseInteger(r)
			}
			if is := s.items.checkParam(r, n); is != nil {
				return is
			}
		}
		return nil
	}
	if v.count > 1 {
		expected := map[schemaType]string{typeString: "string", typeInteger: "integer", typeBoolean: "boolean"}[s.typ]
		got := v.previewAll(s)
		if s.enum != nil {
			return s.checkEnum(got, got)
		}
		return issueType(expected, got)
	}
	return s.checkParam(v.s, v.n)
}

func (s *schema) checkParam(value string, n float64) *issue {
	switch s.typ {
	case typeInteger:
		return s.checkInteger(n)
	case typeBoolean:
		return nil
	}
	return s.checkString(value)
}

// previewAll shows a repeated scalar as the array it was read as.
func (v *paramValue) previewAll(s *schema) string {
	one := func(value string) string {
		switch s.typ {
		case typeInteger:
			n, _ := parseInteger(value)
			return jsonscan.FormatNumber(n)
		case typeBoolean:
			return value
		}
		return previewString(value)
	}
	out := "[" + one(v.s) + ", " + one(v.rest[0])
	if v.count > 2 {
		out += ", ..."
	}
	return out + "]"
}

func (v *paramValue) setDefault(s *schema) {
	v.count = 1
	switch s.typ {
	case typeInteger:
		v.n = jsonscan.Number(s.def)
	case typeString:
		v.s = jsonscan.String(s.def)
	default:
		v.s = string(s.def)
	}
}

// Method returns the method the parameters are for.
func (p *Params) Method() *Method { return p.m }

// All returns the parameters that are present or have a default, as string, int,
// bool or []string.
func (p *Params) All() map[string]any {
	out := map[string]any{}
	for i, prop := range p.m.params {
		if p.values[i].count == 0 {
			continue
		}
		switch prop.schema.typ {
		case typeInteger:
			out[prop.name] = p.Int(prop.name)
		case typeBoolean:
			out[prop.name] = p.Bool(prop.name)
		case typeArray:
			out[prop.name] = p.Strings(prop.name)
		default:
			out[prop.name] = p.String(prop.name)
		}
	}
	return out
}

func (p *Params) value(name string, want schemaType, array bool) *paramValue {
	for i := range p.m.params {
		if p.m.params[i].name != name {
			continue
		}
		s := p.m.params[i].schema
		if (s.typ == typeArray) != array {
			break
		}
		if array {
			s = s.items
		}
		if s.typ != want {
			break
		}
		return &p.values[i]
	}
	panic(fmt.Sprintf("lexicon: %s has no parameter %q of that type", p.m.NSID, name))
}

// String returns a string parameter, or "" if it was absent. An empty value
// counts as absent.
func (p *Params) String(name string) string { return p.value(name, typeString, false).s }

// Int returns an integer parameter. If it was absent this is the lexicon's
// default, or 0.
func (p *Params) Int(name string) int { return toInt(p.value(name, typeInteger, false).n) }

// LookupInt is Int for a parameter whose 0 and absence differ.
func (p *Params) LookupInt(name string) (int, bool) {
	v := p.value(name, typeInteger, false)
	return toInt(v.n), v.count > 0
}

// toInt returns the nearest int. It may have 32 bits.
func toInt(n float64) int {
	switch {
	case n >= math.MaxInt:
		return math.MaxInt
	case n <= math.MinInt:
		return math.MinInt
	}
	return int(n)
}

// Bool returns a boolean parameter. If it was absent this is the lexicon's
// default, or false.
func (p *Params) Bool(name string) bool { return p.value(name, typeBoolean, false).s == "true" }

// Strings returns the values of an array parameter in order.
func (p *Params) Strings(name string) []string {
	v := p.value(name, typeString, true)
	if v.count == 0 {
		return nil
	}
	return append([]string{v.s}, v.rest...)
}

// PlainQuery returns query with only what ParseParams sees in it, written so
// that net/url reads the same: without pairs that have no name or no value, and
// with a stray "%" or ";" escaped. (net/url takes an empty value for a value and
// drops a pair it cannot decode.) A query that is plain already is returned as
// it is.
func PlainQuery(query string) string {
	if isPlainQuery(query) {
		return query
	}
	var b strings.Builder
	for query != "" {
		var pair string
		pair, query, _ = strings.Cut(query, "&")
		name, value, _ := strings.Cut(pair, "=")
		if value == "" || name == "" {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte('&')
		}
		b.WriteString(url.QueryEscape(unescapeQuery(name)))
		b.WriteByte('=')
		b.WriteString(url.QueryEscape(unescapeQuery(value)))
	}
	return b.String()
}

func isPlainQuery(query string) bool {
	for query != "" {
		var pair string
		pair, query, _ = strings.Cut(query, "&")
		name, value, _ := strings.Cut(pair, "=")
		if value == "" || name == "" {
			return false
		}
		escaped := false
		for i := 0; i < len(pair); i++ {
			switch c := pair[i]; {
			case c == ';' || c >= utf8.RuneSelf:
				return false
			case c == '%':
				if i+2 >= len(pair) || !isHex(pair[i+1]) || !isHex(pair[i+2]) {
					return false
				}
				escaped = escaped || pair[i+1] >= '8'
			}
		}
		// Escapes may spell something that is not UTF-8.
		if escaped {
			if n, err := url.QueryUnescape(pair); err != nil || !utf8.ValidString(n) {
				return false
			}
		}
	}
	return true
}

// unescapeQuery decodes a name or value as URLSearchParams does: a malformed
// escape stands for itself, and bytes that are not UTF-8 become U+FFFD.
func unescapeQuery(s string) string {
	if strings.IndexByte(s, '%') < 0 && strings.IndexByte(s, '+') < 0 {
		return WellFormed(s)
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '+':
			b = append(b, ' ')
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b = append(b, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
		default:
			b = append(b, c)
		}
	}
	return WellFormed(string(b))
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	if c <= '9' {
		return c - '0'
	}
	return c&15 + 9
}

// WellFormed replaces what is not UTF-8 as a WHATWG decoder does: each longest
// prefix of a character that breaks off becomes one U+FFFD.
func WellFormed(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	b := make([]byte, 0, len(s)+8)
	for i := 0; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		if r != utf8.RuneError || w > 1 {
			b = append(b, s[i:i+w]...)
			i += w
			continue
		}
		b = append(b, "\uFFFD"...)
		i += brokenPrefix(s[i:])
	}
	return string(b)
}

// brokenPrefix is how many bytes of the invalid sequence s starts with could
// have begun a character.
func brokenPrefix(s string) int {
	c := s[0]
	need, lo, hi := 0, byte(0x80), byte(0xbf)
	switch {
	case c >= 0xc2 && c <= 0xdf:
		need = 1
	case c >= 0xe0 && c <= 0xef:
		need = 2
		if c == 0xe0 {
			lo = 0xa0
		} else if c == 0xed {
			hi = 0x9f
		}
	case c >= 0xf0 && c <= 0xf4:
		need = 3
		if c == 0xf0 {
			lo = 0x90
		} else if c == 0xf4 {
			hi = 0x8f
		}
	}
	n := 1
	for ; n <= need && n < len(s) && s[n] >= lo && s[n] <= hi; n++ {
		lo, hi = 0x80, 0xbf
	}
	return n
}
