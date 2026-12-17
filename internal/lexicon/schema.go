// Package lexicon checks values against lexicon definitions, as the reference
// implementation does: packages/lex/lex-schema in bluesky-social/atproto. The
// same values pass, and what is wrong with the others is found in the same
// order and worded the same way, since clients see that text.
//
// The definitions are the documents in lexicons.FS. Each is compiled when it is
// first asked for, and then shared. Values are checked as JSON, without being
// decoded: see internal/jsonscan.
//
// A Method checks a request's query parameters and JSON body, and a Record a
// record. The two differ as they do in the reference, which parses input but
// validates records: input has defaults filled in, and may use a CID link where
// a string is wanted, while a record has to be right as it stands.
//
// internal/lexschema also reads lexicon documents, but into maps, which lose
// the order of an object's properties. That order decides which of several
// problems the reference reports, so this package reads them itself.
package lexicon

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/clipperhouse/uax29/v2/graphemes"
	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/haileyok/cocoon/internal/jsonscan"
	"github.com/haileyok/cocoon/lexicons"
	"github.com/jcalabro/atmos"
	"github.com/jcalabro/atmos/cbor"
)

type schemaType uint8

const (
	typeUnknown schemaType = iota // any object
	typeString
	typeInteger
	typeBoolean
	typeBytes
	typeCIDLink
	typeBlob
	typeArray
	typeObject
	typeUnion
	typeRecord // an object (items) that must have typeName as its $type
	typeNever
)

// schema is a compiled definition.
type schema struct {
	typ schemaType

	// string, in UTF-8 bytes and graphemes; bytes; array. -1 is no limit.
	minLength, maxLength       int
	minGraphemes, maxGraphemes int
	formatName                 string // as messages name the format
	checkFormat                func(string) bool

	// integer
	min, max       float64
	hasMin, hasMax bool

	// The values allowed by enum or const, as JSON.
	enum []string

	// def is the raw JSON default, or nil.
	def []byte

	items *schema // array; record: the object

	props []property // object, in document order
	// typ$ is set for an object that has a name of its own (a def other than a
	// method's input): its $type, if present, must be this.
	typeName string

	refs   []*schema // union: each an object with a typeName
	closed bool

	accept  []string // blob
	maxSize float64  // blob, -1 is no limit
}

type property struct {
	name               string
	schema             *schema
	required, nullable bool
}

// issue is the first thing found wrong with a value.
type issue struct {
	message string
	// path is where, after the "$": ".writes[0].rkey". It is built from the
	// inside out, and only when there is something to report.
	path string
}

func (i *issue) in(segment string) *issue {
	i.path = segment + i.path
	return i
}

func (i *issue) Error() string { return i.message + " at $" + i.path }

func pathKey(key string) string {
	for i := range len(key) {
		c := key[i]
		if c == '_' || c == '$' && i == 0 || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && jsonscan.IsDigit(c) {
			continue
		}
		return "[" + string(jsonscan.AppendString(nil, key)) + "]"
	}
	if key == "" {
		return `[""]`
	}
	return "." + key
}

func pathIndex(i int) string { return "[" + strconv.Itoa(i) + "]" }

func oneOf(values []string) string {
	switch len(values) {
	case 0:
		return ""
	case 1:
		return values[0]
	}
	return "one of " + strings.Join(values[:len(values)-1], ", ") + " or " + values[len(values)-1]
}

func issueType(expected, got string) *issue {
	if expected == "$typed" {
		expected = `an object which includes the "$type" property`
	}
	return &issue{message: "Expected " + expected + " value type (got " + got + ")"}
}

func issueRequired(key string) *issue {
	return &issue{message: `Missing required key "` + key + `"`}
}

func issueSize(what, side, limitName, limit, got string) *issue {
	return &issue{message: what + " too " + side + " (" + limitName + " " + limit + ", got " + got + ")"}
}

func issueTooBig(what string, limit, got string) *issue {
	return issueSize(what, "big", "maximum", limit, got)
}

func issueTooSmall(what string, limit, got string) *issue {
	return issueSize(what, "small", "minimum", limit, got)
}

// previewString is how a message quotes a string: at most 256 UTF-16 units.
func previewString(s string) string {
	const limit = 256
	if len(s) >= limit {
		n := 0
		for i := 0; i < len(s); {
			r, w := utf8.DecodeRuneInString(s[i:])
			units := 1
			if r == utf8.RuneError && w == 1 {
				if _, ok := jsonscan.SurrogateAt(s, i); ok {
					w = 3
				}
			} else if r > 0xffff {
				units = 2
			}
			n += units
			i += w
		}
		if n >= limit {
			s = cutUTF16(s, limit-1) + "…"
		}
	}
	return string(jsonscan.AppendString(nil, s))
}

// cutUTF16 is s.slice(0, n) in JS, which can split a character in two.
func cutUTF16(s string, n int) string {
	for i := 0; i < len(s); {
		if n == 0 {
			return s[:i]
		}
		r, w := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && w == 1 {
			w = 3 // a lone surrogate
		}
		if r > 0xffff {
			if n == 1 {
				return string(jsonscan.AppendSurrogate([]byte(s[:i]), uint16(0xd800+(r-0x10000)>>10)))
			}
			n--
		}
		n--
		i += w
	}
	return s
}

// preview is how a message shows a JSON value.
func preview(raw []byte) string {
	switch raw[0] {
	case '"':
		return previewString(jsonscan.String(raw))
	case '[':
		it, b, n := jsonscan.Array(raw), []byte{'['}, 0
		for v, ok := it.Next(); ok; v, ok = it.Next() {
			if n == 2 {
				b = append(b, ", ..."...)
				break
			}
			if n > 0 {
				b = append(b, ", "...)
			}
			b = append(b, preview(v)...)
			n++
		}
		return string(append(b, ']'))
	case '{':
		switch classify(raw) {
		case objectCID:
			return "cid"
		case objectBytes:
			return "object"
		}
		it, b := jsonscan.Object(raw), []byte{'{'}
		var seen []string
		for k, _, ok := it.Next(); ok; k, _, ok = it.Next() {
			key := jsonscan.String(k)
			if slices.Contains(seen, key) {
				continue
			}
			if len(seen) == 2 {
				b = append(b, ", ..."...)
				break
			}
			if len(seen) > 0 {
				b = append(b, ", "...)
			}
			b = jsonscan.AppendString(b, key)
			b = append(b, ": ..."...)
			seen = append(seen, key)
		}
		return string(append(b, '}'))
	case 't', 'f', 'n':
		return string(raw)
	}
	return jsonscan.FormatNumber(jsonscan.Number(raw))
}

// The data model's own types are written in JSON as objects with one special
// key: {"$link": cid} and {"$bytes": base64}. They are not plain objects.

type objectClass uint8

const (
	objectPlain objectClass = iota
	objectCID
	objectBytes
)

func classify(raw []byte) objectClass {
	it := jsonscan.Object(raw)
	k, v, ok := it.Next()
	if !ok || len(k) < 4 || k[1] != '$' && k[1] != '\\' || v[0] != '"' {
		return objectPlain
	}
	link, isBytes := jsonscan.KeyIs(k, "$link"), jsonscan.KeyIs(k, "$bytes")
	if !link && !isBytes {
		return objectPlain
	}
	for k, v2, ok := it.Next(); ok; k, v2, ok = it.Next() {
		if link != jsonscan.KeyIs(k, "$link") || isBytes != jsonscan.KeyIs(k, "$bytes") || v2[0] != '"' {
			return objectPlain
		}
		v = v2
	}
	if link {
		if isCID(jsonscan.String(v)) {
			return objectCID
		}
		return objectPlain
	}
	if _, ok := decodeBase64(jsonscan.String(v)); ok {
		return objectBytes
	}
	return objectPlain
}

// decodeBase64 takes padded and unpadded base64, as the reference does.
func decodeBase64(s string) ([]byte, bool) {
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
	return b, err == nil
}

func isCID(s string) bool {
	if len(s) > 1 && s[0] == 'b' {
		if _, err := cbor.ParseCIDString(s); err == nil {
			return true
		}
	}
	_, err := cidutil.Decode(s)
	return err == nil || cidutil.IsUnsupported(err)
}

// isCanonicalCID is the cid string format: a CID in its usual base.
func isCanonicalCID(s string) bool {
	if len(s) > 256 {
		return false
	}
	c, err := cidutil.Decode(s)
	if err == nil {
		return c.String() == s
	}
	var u *cidutil.UnsupportedError
	return errors.As(err, &u) && u.String() == s
}

// isDatetime is the reference's check (syntax/src/datetime.ts): its pattern,
// and then whatever Date accepts. Date takes the 31st of any month, so
// 2026-02-31 is a datetime; a leap second is not.
func isDatetime(s string) bool {
	if len(s) > 64 || len(s) < len("2006-01-02T15:04:05Z") || strings.HasSuffix(s, "-00:00") {
		return false
	}
	num := func(i, n int) int {
		v := 0
		for _, c := range []byte(s[i : i+n]) {
			if !jsonscan.IsDigit(c) {
				return -1
			}
			v = v*10 + int(c-'0')
		}
		return v
	}
	if s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':' {
		return false
	}
	year, month, day, hour, minute, second := num(0, 4), num(5, 2), num(8, 2), num(11, 2), num(14, 2), num(17, 2)
	if year < 0 || month < 1 || month > 12 || day < 1 || day > 31 || hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 59 {
		return false
	}
	rest := s[19:]
	if rest[0] == '.' {
		n := 1
		for n < len(rest) && jsonscan.IsDigit(rest[n]) {
			n++
		}
		if n == 1 {
			return false
		}
		rest = rest[n:]
	}
	offset := 0
	if rest != "Z" {
		if len(rest) != 6 || rest[0] != '+' && rest[0] != '-' || rest[3] != ':' {
			return false
		}
		i := len(s) - 6
		h, m := num(i+1, 2), num(i+4, 2)
		if h < 0 || h > 23 || m < 0 || m > 59 {
			return false
		}
		offset = h*60 + m
		if rest[0] == '-' {
			offset = -offset
		}
	}
	// In UTC it must still be in the years 0 to 9999.
	utc := time.Date(year, time.Month(month), day, hour, minute-offset, second, 0, time.UTC)
	return utc.Year() >= 0 && utc.Year() <= 9999
}

// isURI is the reference's pattern (syntax/src/uri.ts):
// /^[A-Za-z][A-Za-z0-9+.-]*:(?:\/\/)?[^\s/][^\s]*$/
func isURI(s string) bool {
	scheme, rest, ok := strings.Cut(s, ":")
	if !ok || scheme == "" || jsonscan.IsDigit(scheme[0]) || strings.IndexByte("+.-", scheme[0]) >= 0 {
		return false
	}
	for _, c := range []byte(scheme) {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || jsonscan.IsDigit(c) || c == '+' || c == '.' || c == '-') {
			return false
		}
	}
	rest = strings.TrimPrefix(rest, "//")
	return rest != "" && rest[0] != '/' && strings.IndexFunc(rest, isJSSpace) < 0
}

// isJSSpace is \s in a JS pattern.
func isJSSpace(r rune) bool {
	return r == '\ufeff' || r != '\u0085' && unicode.IsSpace(r)
}

func valid[T any](parse func(string) (T, error)) func(string) bool {
	return func(s string) bool {
		_, err := parse(s)
		return err == nil
	}
}

// formats are lex-schema's string formats, with what messages call them.
var formats = map[string]struct {
	name  string
	check func(string) bool
}{
	"at-identifier": {"AT identifier", valid(atmos.ParseATIdentifier)},
	"at-uri":        {"at-uri", isATURI},
	"cid":           {"CID string", isCanonicalCID},
	"datetime":      {"datetime", isDatetime},
	"did":           {"DID", valid(atmos.ParseDID)},
	"handle":        {"handle", valid(atmos.ParseHandle)},
	"language":      {"language", isLanguage},
	"nsid":          {"NSID", valid(atmos.ParseNSID)},
	"record-key":    {"record key", valid(atmos.ParseRecordKey)},
	"space-ref":     {"space-ref", isSpaceRef},
	"tid":           {"TID string", valid(atmos.ParseTID)},
	"uri":           {"uri", isURI},
}

// countGraphemes counts grapheme clusters by the rules of Unicode 17, as the
// reference's Intl.Segmenter does.
func countGraphemes(s string) int {
	n := 0
	for g := graphemes.FromString(s); g.Next(); {
		n++
	}
	return n
}

// checkString checks a decoded string.
func (s *schema) checkString(v string) *issue {
	if s.enum != nil {
		return s.checkEnum(string(jsonscan.AppendString(nil, v)), previewString(v))
	}
	if jsonscan.HasLoneSurrogate(v) {
		return &issue{message: "String contains a lone surrogate"}
	}
	if s.minLength >= 0 && len(v) < s.minLength {
		return issueTooSmall("string", strconv.Itoa(s.minLength), strconv.Itoa(len(v)))
	}
	if s.maxLength >= 0 && len(v) > s.maxLength {
		return issueTooBig("string", strconv.Itoa(s.maxLength), strconv.Itoa(len(v)))
	}
	if s.minGraphemes >= 0 {
		// The reference reports the UTF-16 length when that alone settles it.
		n := jsonscan.UTF16Len([]byte(v))
		if n >= s.minGraphemes {
			n = countGraphemes(v)
		}
		if n < s.minGraphemes {
			return issueTooSmall("grapheme", strconv.Itoa(s.minGraphemes), strconv.Itoa(n))
		}
	}
	// A string has at most as many graphemes as bytes.
	if s.maxGraphemes >= 0 && len(v) > s.maxGraphemes {
		if n := countGraphemes(v); n > s.maxGraphemes {
			return issueTooBig("grapheme", strconv.Itoa(s.maxGraphemes), strconv.Itoa(n))
		}
	}
	if s.checkFormat != nil && !s.checkFormat(v) {
		return &issue{message: "Invalid " + s.formatName + " (got " + previewString(v) + ")"}
	}
	return nil
}

func (s *schema) checkInteger(f float64) *issue {
	got := func() string { return jsonscan.FormatNumber(f) }
	if s.enum != nil {
		return s.checkEnum(got(), got())
	}
	if !jsonscan.IsSafeInteger(f) {
		return issueType("integer", got())
	}
	if s.hasMin && f < s.min {
		return issueTooSmall("integer", jsonscan.FormatNumber(s.min), got())
	}
	if s.hasMax && f > s.max {
		return issueTooBig("integer", jsonscan.FormatNumber(s.max), got())
	}
	return nil
}

func (s *schema) checkEnum(value, got string) *issue {
	if slices.Contains(s.enum, value) {
		return nil
	}
	return &issue{message: "Expected " + oneOf(s.enum) + " (got " + got + ")"}
}

func (s *schema) checkLength(what string, n int) *issue {
	if s.minLength >= 0 && n < s.minLength {
		return issueTooSmall(what, strconv.Itoa(s.minLength), strconv.Itoa(n))
	}
	if s.maxLength >= 0 && n > s.maxLength {
		return issueTooBig(what, strconv.Itoa(s.maxLength), strconv.Itoa(n))
	}
	return nil
}

// maxNesting bounds recursion over a body. The reference bounds records at
// 256 levels and has no limit of its own elsewhere.
const maxNesting = 10_000

// checker is the state of one check.
type checker struct {
	// validate is set for a record and unset for input: see the package doc.
	validate bool
	// rewrite is set when the value was accepted but is not what the reference
	// hands its handlers: see schema.rewrite.
	rewrite bool
}

// parse checks a JSON value and returns it as the reference's parse would.
func (s *schema) parse(raw []byte) ([]byte, *issue) {
	var c checker
	if is := s.check(&c, raw, 0); is != nil {
		return nil, is
	}
	if c.rewrite {
		raw = s.rewrite(nil, raw)
	}
	return raw, nil
}

// rewrite appends an accepted value to b with absent properties that have a
// default filled in, and with a string where the body had a CID link and the
// schema asks for a string.
func (s *schema) rewrite(b, raw []byte) []byte {
	switch s.typ {
	case typeString:
		if raw[0] == '{' {
			return jsonscan.AppendString(b, linkString(raw))
		}
	case typeRecord:
		return s.items.rewrite(b, raw)
	case typeArray:
		b = append(b, '[')
		it, n := jsonscan.Array(raw), 0
		for v, ok := it.Next(); ok; v, ok = it.Next() {
			if n > 0 {
				b = append(b, ',')
			}
			b = s.items.rewrite(b, v)
			n++
		}
		return append(b, ']')
	case typeUnion:
		if t, _ := jsonscan.Member(raw, "$type"); t[0] == '"' {
			name := jsonscan.String(t)
			for _, ref := range s.refs {
				if ref.typeName == name {
					return ref.rewrite(b, raw)
				}
			}
		}
	case typeObject:
		b = append(b, '{')
		it, n := jsonscan.Object(raw), 0
		seen := make([]bool, len(s.props))
		for k, v, ok := it.Next(); ok; k, v, ok = it.Next() {
			if n > 0 {
				b = append(b, ',')
			}
			n++
			b = append(append(b, k...), ':')
			i := s.propertyIndex(k)
			if i < 0 || v[0] == 'n' && s.props[i].nullable {
				b = append(b, v...)
				continue
			}
			seen[i] = true
			b = s.props[i].schema.rewrite(b, v)
		}
		for i := range s.props {
			if p := &s.props[i]; !seen[i] && p.schema.def != nil {
				if _, present := jsonscan.Member(raw, p.name); present {
					continue // null
				}
				if n > 0 {
					b = append(b, ',')
				}
				n++
				b = append(jsonscan.AppendString(b, p.name), ':')
				b = append(b, p.schema.def...)
			}
		}
		return append(b, '}')
	}
	return append(b, raw...)
}

// linkString is the CID in a link object, in its usual base.
func linkString(raw []byte) string {
	v, _ := jsonscan.Member(raw, "$link")
	s := jsonscan.String(v)
	c, err := cidutil.Decode(s)
	if err == nil {
		return c.String()
	}
	var u *cidutil.UnsupportedError
	if errors.As(err, &u) {
		return u.String()
	}
	return s
}

// check checks a JSON value.
func (s *schema) check(c *checker, raw []byte, depth int) *issue {
	if depth > maxNesting {
		return &issue{message: "Input is too deeply nested"}
	}
	if s.enum != nil && raw[0] != '"' && !(s.typ == typeInteger && (raw[0] == '-' || jsonscan.IsDigit(raw[0]))) {
		return s.checkEnum(string(raw), preview(raw))
	}
	switch s.typ {
	case typeString:
		if raw[0] == '{' && !c.validate && classify(raw) == objectCID {
			c.rewrite = true
			return s.checkString(linkString(raw))
		}
		if raw[0] != '"' {
			return issueType("string", preview(raw))
		}
		return s.checkString(jsonscan.String(raw))
	case typeInteger:
		if raw[0] != '-' && !jsonscan.IsDigit(raw[0]) {
			return issueType("integer", preview(raw))
		}
		return s.checkInteger(jsonscan.Number(raw))
	case typeBoolean:
		if raw[0] != 't' && raw[0] != 'f' {
			return issueType("boolean", preview(raw))
		}
		return nil
	case typeBytes:
		if raw[0] != '{' || classify(raw) != objectBytes {
			return issueType("bytes", preview(raw))
		}
		v, _ := jsonscan.Member(raw, "$bytes")
		b, _ := decodeBase64(jsonscan.String(v))
		return s.checkLength("bytes", len(b))
	case typeCIDLink:
		if raw[0] != '{' || classify(raw) != objectCID {
			return issueType("cid", preview(raw))
		}
		return nil
	case typeBlob:
		return s.checkBlob(raw)
	case typeArray:
		return s.checkArray(c, raw, depth)
	case typeUnknown:
		if raw[0] != '{' || classify(raw) != objectPlain {
			return issueType("object", preview(raw))
		}
		return checkAny(raw, depth)
	case typeObject:
		return s.checkObject(c, raw, depth)
	case typeUnion:
		return s.checkUnion(c, raw, depth)
	case typeRecord:
		if is := s.items.check(c, raw, depth); is != nil {
			return is
		}
		// Last, as in the reference.
		got := "undefined"
		if t, ok := jsonscan.Member(raw, "$type"); ok {
			if t[0] == '"' && jsonscan.String(t) == s.typeName {
				return nil
			}
			got = preview(t)
		}
		return (&issue{message: "Expected " + previewString(s.typeName) + " (got " + got + ")"}).in(".$type")
	}
	return issueType("never", preview(raw))
}

func (s *schema) checkArray(c *checker, raw []byte, depth int) *issue {
	if raw[0] != '[' {
		return issueType("array", preview(raw))
	}
	if s.minLength >= 0 || s.maxLength >= 0 {
		n, it := 0, jsonscan.Array(raw)
		for _, ok := it.Next(); ok; _, ok = it.Next() {
			n++
		}
		if is := s.checkLength("array", n); is != nil {
			return is
		}
	}
	it := jsonscan.Array(raw)
	for i := 0; ; i++ {
		v, ok := it.Next()
		if !ok {
			return nil
		}
		if is := s.items.check(c, v, depth+1); is != nil {
			return is.in(pathIndex(i))
		}
	}
}

func (s *schema) checkObject(c *checker, raw []byte, depth int) *issue {
	if raw[0] != '{' || classify(raw) != objectPlain {
		return issueType("object", preview(raw))
	}
	if s.typeName != "" {
		if t, ok := jsonscan.Member(raw, "$type"); ok && (t[0] != '"' || jsonscan.String(t) != s.typeName) {
			return (&issue{message: "Expected " + previewString(s.typeName) + " (got " + preview(t) + ")"}).in(".$type")
		}
	}
	var buf [12][]byte
	values := s.members(raw, buf[:0])
	for i := range s.props {
		p := &s.props[i]
		v := values[i]
		if v == nil {
			if p.schema.def != nil && !c.validate {
				c.rewrite = true
			} else if p.required {
				return issueRequired(p.name)
			}
			continue
		}
		if v[0] == 'n' && p.nullable {
			continue
		}
		if is := p.schema.check(c, v, depth+1); is != nil {
			return is.in(pathKey(p.name))
		}
	}
	return nil
}

// members finds an object's declared properties in one pass over it: result i
// is property i's raw value, or nil.
func (s *schema) members(raw []byte, buf [][]byte) [][]byte {
	if cap(buf) < len(s.props) {
		buf = make([][]byte, 0, len(s.props))
	}
	values := buf[:len(s.props)]
	clear(values)
	it := jsonscan.Object(raw)
	for {
		k, v, ok := it.Next()
		if !ok {
			return values
		}
		if i := s.propertyIndex(k); i >= 0 {
			values[i] = v
		}
	}
}

// propertyIndex returns the property a raw key names, or -1.
func (s *schema) propertyIndex(key []byte) int {
	for i := range s.props {
		if jsonscan.KeyIs(key, s.props[i].name) {
			return i
		}
	}
	return -1
}

func (s *schema) checkUnion(c *checker, raw []byte, depth int) *issue {
	if raw[0] != '{' || classify(raw) != objectPlain {
		return issueType("$typed", preview(raw))
	}
	t, ok := jsonscan.Member(raw, "$type")
	if !ok {
		return issueType("$typed", preview(raw))
	}
	if t[0] == '"' {
		name := jsonscan.String(t)
		for _, ref := range s.refs {
			if ref.typeName == name {
				return ref.check(c, raw, depth)
			}
		}
	}
	if s.closed {
		names := make([]string, len(s.refs))
		for i, ref := range s.refs {
			names[i] = previewString(ref.typeName)
		}
		return (&issue{message: "Expected " + oneOf(names) + " (got " + preview(t) + ")"}).in(".$type")
	}
	if t[0] != '"' {
		return issueType("string", preview(t)).in(".$type")
	}
	return nil
}

func (s *schema) checkBlob(raw []byte) *issue {
	wrong := func() *issue { return issueType("blob", preview(raw)) }
	if raw[0] != '{' {
		return wrong()
	}
	var typ, mime, size, ref []byte
	it := jsonscan.Object(raw)
	for k, v, ok := it.Next(); ok; k, v, ok = it.Next() {
		switch {
		case jsonscan.KeyIs(k, "$type"):
			typ = v
		case jsonscan.KeyIs(k, "mimeType"):
			mime = v
		case jsonscan.KeyIs(k, "size"):
			size = v
		case jsonscan.KeyIs(k, "ref"):
			ref = v
		default:
			return wrong()
		}
	}
	if typ == nil || typ[0] != '"' || jsonscan.String(typ) != "blob" ||
		mime == nil || mime[0] != '"' ||
		size == nil || size[0] != '-' && !jsonscan.IsDigit(size[0]) ||
		ref == nil || ref[0] != '{' || classify(ref) != objectCID {
		return wrong()
	}
	m, n := jsonscan.String(mime), jsonscan.Number(size)
	link, _ := jsonscan.Member(ref, "$link")
	if !strings.Contains(m, "/") || !jsonscan.IsSafeInteger(n) || n < 0 {
		return wrong()
	}
	if _, err := cidutil.Decode(jsonscan.String(link)); err != nil {
		return wrong() // a CID, but not of a kind atproto uses
	}
	if len(s.accept) > 0 && !acceptsMime(s.accept, m) {
		accept := make([]string, len(s.accept))
		for i, a := range s.accept {
			accept[i] = previewString(a)
		}
		return (&issue{message: "Expected " + oneOf(accept) + " (got " + previewString(m) + ")"}).in(".mimeType")
	}
	if s.maxSize >= 0 && n > s.maxSize {
		return issueTooBig("blob", jsonscan.FormatNumber(s.maxSize), jsonscan.FormatNumber(n))
	}
	return nil
}

func acceptsMime(accept []string, mime string) bool {
	for _, a := range accept {
		if a == "*/*" || a == mime {
			return true
		}
		if prefix, ok := strings.CutSuffix(a, "*"); ok && strings.HasSuffix(prefix, "/") && strings.HasPrefix(mime, prefix) {
			return true
		}
	}
	return false
}

// checkAny checks a value no schema describes against the data model: numbers
// must be integers.
func checkAny(raw []byte, depth int) *issue {
	if depth > maxNesting {
		return &issue{message: "Input is too deeply nested"}
	}
	switch c := raw[0]; {
	case c == '-' || jsonscan.IsDigit(c):
		// Any integral number will do here, not only a safe one.
		if f := jsonscan.Number(raw); f != math.Trunc(f) || math.IsInf(f, 0) {
			return &issue{message: "Expected one of null, boolean, integer, string, cid, bytes, array or object value type (got " + jsonscan.FormatNumber(f) + ")"}
		}
	case c == '"':
		// A lone surrogate is refused where the value is used.
	case c == '[':
		it := jsonscan.Array(raw)
		for i := 0; ; i++ {
			v, ok := it.Next()
			if !ok {
				break
			}
			if is := checkAny(v, depth+1); is != nil {
				return is.in(pathIndex(i))
			}
		}
	case c == '{':
		it := jsonscan.Object(raw)
		for k, v, ok := it.Next(); ok; k, v, ok = it.Next() {
			if is := checkAny(v, depth+1); is != nil {
				return is.in(pathKey(jsonscan.String(k)))
			}
		}
	}
	return nil
}

// Compiling. Documents are read from lexicons.FS when a method or record is
// first asked for, and each definition is compiled once.

// Method is a query, procedure or subscription.
type Method struct {
	NSID string
	// Procedure is set for a method called with POST.
	Procedure    bool
	Subscription bool
	// Encoding is the content type of the method's input, or "" if it takes
	// none.
	Encoding string

	params []property
	input  *schema // nil if there is no schema for it
}

// HasParam reports whether the method declares a query parameter.
func (m *Method) HasParam(name string) bool {
	return slices.ContainsFunc(m.params, func(p property) bool { return p.name == name })
}

// HasSchema reports whether the method takes a JSON body described by a schema,
// and not, say, a blob.
func (m *Method) HasSchema() bool { return m.input != nil }

// ParseInput checks a JSON body, given as a raw value (see jsonscan.Parse), and
// returns it with defaults filled in. The error's text is the reference's
// message for the caller.
func (m *Method) ParseInput(raw []byte) ([]byte, error) {
	raw, is := m.input.parse(raw)
	if is != nil {
		return nil, is
	}
	return raw, nil
}

type registry struct {
	mu      sync.Mutex
	docs    map[string][]byte // by NSID: the document's defs
	schemas map[string]*schema
	methods sync.Map // NSID → *Method, nil if there is none
	records sync.Map // NSID → *Record, nil if there is none
}

var reg = &registry{docs: map[string][]byte{}, schemas: map[string]*schema{}}

// MethodFor returns the method nsid names, or nil if there is no lexicon for
// one here.
func MethodFor(nsid string) *Method {
	if m, ok := reg.methods.Load(nsid); ok {
		return m.(*Method)
	}
	// Only names with a document are remembered, so callers can't fill the map.
	reg.mu.Lock()
	defer reg.mu.Unlock()
	main := reg.def(nsid, "main")
	if main == nil {
		return nil
	}
	m := &Method{NSID: nsid}
	switch text(main, "type") {
	case "query":
	case "procedure":
		m.Procedure = true
	case "subscription":
		m.Subscription = true
	default:
		m = nil
	}
	if m != nil {
		if params, ok := jsonscan.Member(main, "parameters"); ok {
			m.params = reg.properties(nsid, params)
		}
		if input, ok := jsonscan.Member(main, "input"); ok {
			m.Encoding = text(input, "encoding")
			if s, ok := jsonscan.Member(input, "schema"); ok {
				m.input = reg.compile(nsid, s, "")
			}
		}
	}
	reg.methods.Store(nsid, m)
	return m
}

func (r *registry) def(nsid, name string) []byte {
	defs, ok := r.docs[nsid]
	if !ok {
		if strings.Contains(nsid, "/") {
			return nil
		}
		doc, err := fs.ReadFile(lexicons.FS, strings.ReplaceAll(nsid, ".", "/")+".json")
		if err != nil {
			return nil
		}
		if err := jsonscan.Check(doc); err != nil {
			panic(fmt.Sprintf("lexicon: lexicon %s: %v", nsid, err))
		}
		doc = doc[jsonscan.SkipSpace(doc, 0):]
		defs, _ = jsonscan.Member(doc, "defs")
		r.docs[nsid] = defs
	}
	if defs == nil {
		return nil
	}
	def, _ := jsonscan.Member(defs, name)
	return def
}

// ref compiles what a ref names: "#def", "nsid" or "nsid#def".
func (r *registry) ref(from, ref string) *schema {
	nsid, name, ok := strings.Cut(ref, "#")
	if nsid == "" {
		nsid = from
	}
	if !ok {
		name = "main"
	}
	id := nsid + "#" + name
	if s, ok := r.schemas[id]; ok {
		return s
	}
	def := r.def(nsid, name)
	if def == nil {
		panic(fmt.Sprintf("lexicon: lexicon %s refers to %s, which is not here", from, id))
	}
	// Recorded before it is complete: definitions can be recursive.
	s := &schema{}
	r.schemas[id] = s
	typeName := id
	if name == "main" {
		typeName = nsid
	}
	*s = *r.compile(nsid, def, typeName)
	return s
}

func newSchema(typ schemaType) *schema {
	return &schema{typ: typ, minLength: -1, maxLength: -1, minGraphemes: -1, maxGraphemes: -1, maxSize: -1}
}

func (s *schema) setFormat(format string) {
	f, ok := formats[format]
	if !ok {
		panic("lexicon: unknown string format " + format)
	}
	s.formatName, s.checkFormat = f.name, f.check
}

func (r *registry) compile(nsid string, def []byte, typeName string) *schema {
	s := newSchema(typeUnknown)
	length := func(name string, to *int) {
		if v, ok := jsonscan.Member(def, name); ok {
			*to = int(jsonscan.Number(v))
		}
	}
	switch t := text(def, "type"); t {
	case "string":
		s.typ = typeString
		length("minLength", &s.minLength)
		length("maxLength", &s.maxLength)
		length("minGraphemes", &s.minGraphemes)
		length("maxGraphemes", &s.maxGraphemes)
		if format := text(def, "format"); format != "" {
			s.setFormat(format)
		}
	case "token":
		s.typ = typeString
		s.enum = []string{string(jsonscan.AppendString(nil, typeName))}
	case "integer":
		s.typ = typeInteger
		if v, ok := jsonscan.Member(def, "minimum"); ok {
			s.min, s.hasMin = jsonscan.Number(v), true
		}
		if v, ok := jsonscan.Member(def, "maximum"); ok {
			s.max, s.hasMax = jsonscan.Number(v), true
		}
	case "boolean":
		s.typ = typeBoolean
	case "bytes":
		s.typ = typeBytes
		length("minLength", &s.minLength)
		length("maxLength", &s.maxLength)
	case "cid-link":
		s.typ = typeCIDLink
	case "blob":
		s.typ = typeBlob
		if v, ok := jsonscan.Member(def, "maxSize"); ok {
			s.maxSize = jsonscan.Number(v)
		}
		s.accept = textList(def, "accept")
	case "unknown":
		s.typ = typeUnknown
	case "array":
		s.typ = typeArray
		length("minLength", &s.minLength)
		length("maxLength", &s.maxLength)
		items, _ := jsonscan.Member(def, "items")
		s.items = r.compile(nsid, items, "")
	case "object":
		s.typ = typeObject
		s.typeName = typeName
		s.props = r.properties(nsid, def)
	case "record":
		s.typ = typeRecord
		s.typeName = typeName
		object, _ := jsonscan.Member(def, "record")
		s.items = r.compile(nsid, object, "")
	case "ref":
		return r.ref(nsid, text(def, "ref"))
	case "union":
		s.typ = typeUnion
		if v, ok := jsonscan.Member(def, "closed"); ok {
			s.closed = v[0] == 't'
		}
		for _, ref := range textList(def, "refs") {
			s.refs = append(s.refs, r.ref(nsid, ref))
		}
		if len(s.refs) == 0 && s.closed {
			s.typ = typeNever
		}
	default:
		panic(fmt.Sprintf("lexicon: lexicon %s: unknown type %q", nsid, t))
	}
	if v, ok := jsonscan.Member(def, "const"); ok {
		s.enum = []string{compact(v)}
	} else if v, ok := jsonscan.Member(def, "enum"); ok {
		s.enum = []string{}
		it := jsonscan.Array(v)
		for v, ok := it.Next(); ok; v, ok = it.Next() {
			s.enum = append(s.enum, compact(v))
		}
	}
	if v, ok := jsonscan.Member(def, "default"); ok {
		s.def = v
	}
	return s
}

// compact is a scalar as appendJSONString or formatNumber would write it.
func compact(raw []byte) string {
	switch c := raw[0]; {
	case c == '"':
		return string(jsonscan.AppendString(nil, jsonscan.String(raw)))
	case c == '-' || jsonscan.IsDigit(c):
		return jsonscan.FormatNumber(jsonscan.Number(raw))
	}
	return string(raw)
}

func (r *registry) properties(nsid string, def []byte) []property {
	props, ok := jsonscan.Member(def, "properties")
	if !ok {
		return nil
	}
	required, nullable := textList(def, "required"), textList(def, "nullable")
	var out []property
	it := jsonscan.Object(props)
	for k, v, ok := it.Next(); ok; k, v, ok = it.Next() {
		name := jsonscan.String(k)
		out = append(out, property{
			name:     name,
			schema:   r.compile(nsid, v, ""),
			required: slices.Contains(required, name),
			nullable: slices.Contains(nullable, name),
		})
	}
	return out
}

func text(obj []byte, name string) string {
	if v, ok := jsonscan.Member(obj, name); ok && v[0] == '"' {
		return jsonscan.String(v)
	}
	return ""
}

func textList(obj []byte, name string) []string {
	v, ok := jsonscan.Member(obj, name)
	if !ok || v[0] != '[' {
		return nil
	}
	var out []string
	it := jsonscan.Array(v)
	for v, ok := it.Next(); ok; v, ok = it.Next() {
		out = append(out, jsonscan.String(v))
	}
	return out
}
