// Package jsonscan reads JSON in place. A document is checked once, and after
// that its values are slices of it, found by skipping over what is not wanted:
// nothing is turned into a tree, and only what a caller asks about is decoded.
//
// The rules for a caller:
//
//   - Check a document first, with Parse or Check. Every other function takes a
//     raw value from a document that passed, and panics or returns nonsense on
//     anything else. None of them reads past the slice it is given.
//   - A raw value has no space around it. Parse returns one, and so do the
//     iterators and Member. Its first byte tells its type: { [ " t f n, or a
//     digit or minus for a number.
//   - Returned slices point into the input. They are valid while it is, and
//     appending to one overwrites what follows it: clip it first (b[:n:n]).
//   - Keys are returned raw, quotes included. Compare them with KeyIs, because
//     "\u0061" is the key "a".
//   - An object can repeat a key. The iterators return every occurrence. The
//     last one counts in JSON.parse and encoding/json, and in Member.
//
// Where JavaScript and Go differ this follows JavaScript, as the reference
// implementation is written in it: errors are worded as V8's, AppendString
// writes what JSON.stringify does, and FormatNumber what String does.
package jsonscan

import (
	"bytes"
	"math"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// SyntaxError is a JSON.parse failure, as V8 words it.
type SyntaxError string

func (e SyntaxError) Error() string { return string(e) }

// Parse checks a document and returns its value without the space around it.
func Parse(b []byte) (value []byte, err error) {
	if err := Check(b); err != nil {
		return nil, err
	}
	return bytes.Trim(b, " \t\r\n"), nil
}

// Check returns the error JSON.parse(b) would raise, or nil. Bytes in a string
// that are not UTF-8 are accepted, as encoding/json does. It keeps its own stack, so nesting costs a bit per level and
// not a stack frame.
func Check(b []byte) error {
	s := scanner{b: b}
	if !s.document() {
		return s.err
	}
	return nil
}

type scanner struct {
	b   []byte
	i   int
	err error
	// stack holds one bit per open container: set for an object.
	stack []uint64
	depth int
}

func (s *scanner) push(object bool) {
	w, bit := s.depth>>6, uint(s.depth&63)
	if w == len(s.stack) {
		s.stack = append(s.stack, 0)
	}
	if object {
		s.stack[w] |= 1 << bit
	} else {
		s.stack[w] &^= 1 << bit
	}
	s.depth++
}

func (s *scanner) inObject() bool {
	d := s.depth - 1
	return s.stack[d>>6]>>(uint(d&63))&1 == 1
}

func (s *scanner) space() {
	for s.i < len(s.b) {
		switch s.b[s.i] {
		case ' ', '\t', '\n', '\r':
			s.i++
		default:
			return
		}
	}
}

func (s *scanner) document() bool {
	for {
		// A value.
		s.space()
		if s.i == len(s.b) {
			return s.unexpected()
		}
		switch c := s.b[s.i]; {
		case c == '"':
			if !s.str() {
				return false
			}
		case c == '-' || c >= '0' && c <= '9':
			if !s.number() {
				return false
			}
		case c == 't':
			if !s.literal("true") {
				return false
			}
		case c == 'f':
			if !s.literal("false") {
				return false
			}
		case c == 'n':
			if !s.literal("null") {
				return false
			}
		case c == '{':
			s.i++
			s.space()
			if s.i < len(s.b) && s.b[s.i] == '}' {
				s.i++
				break
			}
			if !s.key("Expected property name or '}'") {
				return false
			}
			s.push(true)
			continue
		case c == '[':
			s.i++
			s.space()
			if s.i < len(s.b) && s.b[s.i] == ']' {
				s.i++
				break
			}
			s.push(false)
			continue
		default:
			return s.unexpected()
		}

		// What follows it.
		for {
			s.space()
			if s.depth == 0 {
				if s.i < len(s.b) {
					return s.failAt("Unexpected non-whitespace character after JSON")
				}
				return true
			}
			object := s.inObject()
			if s.i < len(s.b) && s.b[s.i] == ',' {
				s.i++
				if object {
					s.space()
					if !s.key("Expected double-quoted property name") {
						return false
					}
				}
				break
			}
			if object {
				if s.i == len(s.b) || s.b[s.i] != '}' {
					return s.failAt("Expected ',' or '}' after property value")
				}
			} else if s.i == len(s.b) || s.b[s.i] != ']' {
				return s.failAt("Expected ',' or ']' after array element")
			}
			s.i++
			s.depth--
		}
	}
}

func (s *scanner) key(missing string) bool {
	if s.i == len(s.b) || s.b[s.i] != '"' {
		return s.failAt(missing)
	}
	if !s.str() {
		return false
	}
	s.space()
	if s.i == len(s.b) || s.b[s.i] != ':' {
		return s.failAt("Expected ':' after property name")
	}
	s.i++
	return true
}

func (s *scanner) str() bool {
	b := s.b
	i := s.i + 1
	for i < len(b) {
		c := b[i]
		if c == '"' {
			s.i = i + 1
			return true
		}
		if c >= 0x20 && c != '\\' {
			i++
			continue
		}
		if c != '\\' {
			s.i = i
			return s.failAt("Bad control character in string literal")
		}
		i++
		if i == len(b) {
			s.i = i
			return s.unexpected()
		}
		switch b[i] {
		case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			i++
		case 'u':
			i++
			for range 4 {
				if i == len(b) {
					s.i = i
					return s.failAt("Bad Unicode escape")
				}
				if !isHex(b[i]) {
					s.i = i
					return s.failAt("Bad Unicode escape")
				}
				i++
			}
		default:
			s.i = i
			return s.failAt("Bad escaped character")
		}
	}
	s.i = len(b)
	return s.failAt("Unterminated string")
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// IsDigit reports whether c is an ASCII digit.
func IsDigit(c byte) bool { return c >= '0' && c <= '9' }

func (s *scanner) number() bool {
	b := s.b
	at := func() byte {
		if s.i < len(b) {
			return b[s.i]
		}
		return 0
	}
	if at() == '-' {
		s.i++
		if !IsDigit(at()) {
			return s.failAt("No number after minus sign")
		}
	}
	if at() == '0' {
		s.i++
		if IsDigit(at()) {
			return s.failAt("Unexpected number")
		}
	} else {
		for IsDigit(at()) {
			s.i++
		}
	}
	if at() == '.' {
		s.i++
		if !IsDigit(at()) {
			return s.failAt("Unterminated fractional number")
		}
		for IsDigit(at()) {
			s.i++
		}
	}
	if c := at(); c == 'e' || c == 'E' {
		s.i++
		if c := at(); c == '+' || c == '-' {
			s.i++
		}
		if !IsDigit(at()) {
			return s.failAt("Exponent part is missing a number")
		}
		for IsDigit(at()) {
			s.i++
		}
	}
	return true
}

func (s *scanner) literal(word string) bool {
	for j := range len(word) {
		if s.i+j == len(s.b) || s.b[s.i+j] != word[j] {
			s.i += j
			return s.unexpected()
		}
	}
	s.i += len(word)
	return true
}

// failAt reports one of V8's messages that names a position.
func (s *scanner) failAt(message string) bool {
	pos, line, col := 0, 1, 1
	for i := 0; i < s.i; {
		r, n := utf8.DecodeRune(s.b[i:])
		i += n
		width := 1
		if r > 0xffff {
			width = 2
		}
		pos += width
		col += width
		// V8 counts \r\n as one line end.
		if r == '\n' || r == '\r' && !(i < s.i && s.b[i] == '\n') {
			line++
			col = 1
		}
	}
	s.err = SyntaxError(message + " in JSON at position " + strconv.Itoa(pos) +
		" (line " + strconv.Itoa(line) + " column " + strconv.Itoa(col) + ")")
	if strings.HasSuffix(message, " after JSON") {
		s.err = SyntaxError(message + " at position " + strconv.Itoa(pos) +
			" (line " + strconv.Itoa(line) + " column " + strconv.Itoa(col) + ")")
	}
	return false
}

// unexpected reports V8's error for a token that cannot start a value, or for
// a broken literal.
func (s *scanner) unexpected() bool {
	if s.i >= len(s.b) {
		s.err = SyntaxError("Unexpected end of JSON input")
		return false
	}
	switch c := s.b[s.i]; {
	case c == '"':
		return s.failAt("Unexpected string")
	case c == '-' || IsDigit(c):
		return s.failAt("Unexpected number")
	}
	// V8 works in UTF-16 units and may cut a surrogate pair in half.
	u := utf16.Encode([]rune(string(s.b)))
	pos := UTF16Len(s.b[:s.i])
	s.err = unexpectedToken(u, pos)
	return false
}

func unexpectedToken(u []uint16, pos int) error {
	if string(utf16.Decode(u)) == "undefined" || string(utf16.Decode(u)) == "NaN" ||
		string(utf16.Decode(u)) == "Infinity" || string(utf16.Decode(u)) == "[object Object]" {
		return SyntaxError(`"` + wtf8(u) + `" is not valid JSON`)
	}
	return unexpectedCharacter(u, pos)
}

func unexpectedCharacter(u []uint16, pos int) error {
	const context = 10
	start, end, pre, post := 0, len(u), "", ""
	if len(u) > 2*context {
		if pos >= context {
			start, pre = pos-context, "..."
		}
		if pos < len(u)-context {
			end, post = pos+context, "..."
		}
	}
	return SyntaxError("Unexpected token '" + wtf8(u[pos:pos+1]) + "', " + pre + `"` + wtf8(u[start:end]) + `"` + post + " is not valid JSON")
}

// UTF16Len is the length of b as a JavaScript string.
func UTF16Len(b []byte) int {
	n := 0
	for i := 0; i < len(b); {
		if b[i] < utf8.RuneSelf {
			i++
			n++
			continue
		}
		r, w := utf8.DecodeRune(b[i:])
		i += w
		n++
		if r > 0xffff {
			n++
		}
	}
	return n
}

// A JS string can hold half of a surrogate pair, which UTF-8 cannot. Where one
// can reach a message it is kept as three bytes, as UTF-8 would encode it if
// it were a character (WTF-8), and AppendString escapes it.

func wtf8(u []uint16) string {
	b := make([]byte, 0, len(u))
	for i := 0; i < len(u); i++ {
		if utf16.IsSurrogate(rune(u[i])) {
			if i+1 < len(u) {
				if r := utf16.DecodeRune(rune(u[i]), rune(u[i+1])); r != utf8.RuneError {
					b = utf8.AppendRune(b, r)
					i++
					continue
				}
			}
			b = AppendSurrogate(b, u[i])
			continue
		}
		b = utf8.AppendRune(b, rune(u[i]))
	}
	return string(b)
}

// AppendSurrogate appends half of a surrogate pair in that form.
func AppendSurrogate(b []byte, u uint16) []byte {
	return append(b, 0xe0|byte(u>>12), 0x80|byte(u>>6)&0xbf, 0x80|byte(u)&0xbf)
}

// SurrogateAt returns the surrogate encoded at s[i:], if there is one.
func SurrogateAt(s string, i int) (uint16, bool) {
	if i+2 < len(s) && s[i] == 0xed && s[i+1] >= 0xa0 && s[i+1] < 0xc0 && s[i+2] >= 0x80 && s[i+2] < 0xc0 {
		return 0xd000 | uint16(s[i+1]&0x3f)<<6 | uint16(s[i+2]&0x3f), true
	}
	return 0, false
}

// HasLoneSurrogate reports whether a decoded string holds half of a pair.
func HasLoneSurrogate(s string) bool {
	for i := strings.IndexByte(s, 0xed); i >= 0 && i < len(s); i++ {
		if _, ok := SurrogateAt(s, i); ok {
			return true
		}
	}
	return false
}

// AppendString appends s as JSON.stringify writes it: unlike
// encoding/json it leaves <, > and & alone.
func AppendString(b []byte, s string) []byte {
	const hex = "0123456789abcdef"
	b = append(b, '"')
	start := 0
	for i := 0; i < len(s); {
		c := s[i]
		if c >= 0x20 && c != '"' && c != '\\' && c != 0xed {
			i++
			continue
		}
		var esc string
		n := 1
		switch {
		case c == '"':
			esc = `\"`
		case c == '\\':
			esc = `\\`
		case c == '\b':
			esc = `\b`
		case c == '\f':
			esc = `\f`
		case c == '\n':
			esc = `\n`
		case c == '\r':
			esc = `\r`
		case c == '\t':
			esc = `\t`
		case c == 0xed:
			u, ok := SurrogateAt(s, i)
			if !ok {
				i++
				continue
			}
			esc = `\u` + string([]byte{hex[u>>12], hex[u>>8&15], hex[u>>4&15], hex[u&15]})
			n = 3
		default:
			esc = `\u00` + string([]byte{hex[c>>4], hex[c&15]})
		}
		b = append(b, s[start:i]...)
		b = append(b, esc...)
		i += n
		start = i
	}
	b = append(b, s[start:]...)
	return append(b, '"')
}

// SkipSpace returns the index of the first byte of b at or after i that is not
// white space.
func SkipSpace(b []byte, i int) int {
	for i < len(b) && (b[i] == ' ' || b[i] == '\n' || b[i] == '\r' || b[i] == '\t') {
		i++
	}
	return i
}

// skipValue returns the index just past the value that starts at b[i].
func skipValue(b []byte, i int) int {
	switch b[i] {
	case '"':
		return skipString(b, i)
	case '{', '[':
		depth := 0
		for {
			switch b[i] {
			case '"':
				i = skipString(b, i)
				continue
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return i + 1
				}
			}
			i++
		}
	}
	for i < len(b) {
		switch b[i] {
		case ',', '}', ']', ' ', '\n', '\r', '\t':
			return i
		}
		i++
	}
	return i
}

func skipString(b []byte, i int) int {
	i++
	for {
		j := bytes.IndexByte(b[i:], '"')
		i += j
		// The quote is escaped if an odd number of backslashes precede it.
		k := i
		for b[k-1] == '\\' {
			k--
		}
		i++
		if (i-1-k)%2 == 0 {
			return i
		}
	}
}

// Object iterates over the members of a raw object.
func Object(raw []byte) ObjectIter { return ObjectIter{b: raw} }

// Array iterates over the elements of a raw array.
func Array(raw []byte) ArrayIter { return ArrayIter{b: raw} }

// ObjectIter walks an object's members in document order. Make one with Object.
type ObjectIter struct {
	b []byte
	i int
}

// Next returns the next member, or ok false after the last. The key is raw.
func (it *ObjectIter) Next() (key, value []byte, ok bool) {
	b := it.b
	i := SkipSpace(b, it.i+1) // past '{' or ','
	if b[i] == '}' {
		return nil, nil, false
	}
	j := skipString(b, i)
	key = b[i:j]
	i = SkipSpace(b, SkipSpace(b, j)+1) // past ':'
	j = skipValue(b, i)
	value = b[i:j]
	it.i = SkipSpace(b, j)
	if b[it.i] == '}' {
		it.i-- // the next call sees the '}'
	}
	return key, value, true
}

// ArrayIter walks an array's elements. Make one with Array.
type ArrayIter struct {
	b []byte
	i int
}

// Next returns the next element, or ok false after the last.
func (it *ArrayIter) Next() (value []byte, ok bool) {
	b := it.b
	i := SkipSpace(b, it.i+1) // past '[' or ','
	if b[i] == ']' {
		return nil, false
	}
	j := skipValue(b, i)
	value = b[i:j]
	it.i = SkipSpace(b, j)
	if b[it.i] == ']' {
		it.i--
	}
	return value, true
}

// KeyIs reports whether a raw key, quotes included, is name.
func KeyIs(key []byte, name string) bool {
	if bytes.IndexByte(key, '\\') < 0 {
		return string(key[1:len(key)-1]) == name
	}
	return String(key) == name
}

// Member returns an object's member. Of several with one name the last counts,
// as in JSON.parse.
func Member(obj []byte, name string) (value []byte, ok bool) {
	it := Object(obj)
	for {
		k, v, more := it.Next()
		if !more {
			return value, ok
		}
		if KeyIs(k, name) {
			value, ok = v, true
		}
	}
}

// String decodes a raw string, quotes included. A lone surrogate escape
// is kept in the form AppendSurrogate gives it.
func String(raw []byte) string {
	raw = raw[1 : len(raw)-1]
	i := bytes.IndexByte(raw, '\\')
	if i < 0 {
		return string(raw)
	}
	b := make([]byte, 0, len(raw))
	b = append(b, raw[:i]...)
	for i < len(raw) {
		c := raw[i]
		if c != '\\' {
			b = append(b, c)
			i++
			continue
		}
		i++
		switch raw[i] {
		case 'b':
			b = append(b, '\b')
		case 'f':
			b = append(b, '\f')
		case 'n':
			b = append(b, '\n')
		case 'r':
			b = append(b, '\r')
		case 't':
			b = append(b, '\t')
		case 'u':
			u := hex4(raw[i+1:])
			i += 5
			if utf16.IsSurrogate(rune(u)) {
				if i+5 < len(raw) && raw[i] == '\\' && raw[i+1] == 'u' {
					if r := utf16.DecodeRune(rune(u), rune(hex4(raw[i+2:]))); r != utf8.RuneError {
						b = utf8.AppendRune(b, r)
						i += 6
						continue
					}
				}
				b = AppendSurrogate(b, u)
				continue
			}
			b = utf8.AppendRune(b, rune(u))
			continue
		default:
			b = append(b, raw[i])
		}
		i++
	}
	return string(b)
}

func hex4(b []byte) uint16 {
	var v uint16
	for _, c := range b[:4] {
		v <<= 4
		switch {
		case c <= '9':
			v |= uint16(c - '0')
		case c <= 'F':
			v |= uint16(c - 'A' + 10)
		default:
			v |= uint16(c - 'a' + 10)
		}
	}
	return v
}

// Number is the number JSON.parse makes of a raw number.
func Number(raw []byte) float64 {
	if len(raw) < 16 {
		n, neg := int64(0), false
		for i, c := range raw {
			if i == 0 && c == '-' {
				neg = true
				continue
			}
			if !IsDigit(c) {
				n = -1
				break
			}
			n = n*10 + int64(c-'0')
		}
		if n > 0 || n == 0 && !neg {
			if neg {
				n = -n
			}
			return float64(n)
		}
	}
	f, _ := strconv.ParseFloat(string(raw), 64) // out of range is ±Inf, as in JS
	return f
}

const maxSafeInteger = 1<<53 - 1

// IsSafeInteger is Number.isSafeInteger(f).
func IsSafeInteger(f float64) bool {
	return f == math.Trunc(f) && math.Abs(f) <= maxSafeInteger
}

// FormatNumber is JavaScript's String(f).
func FormatNumber(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	case f == 0:
		return "0"
	}
	if a := math.Abs(f); a >= 1e21 || a < 1e-6 {
		s := strconv.FormatFloat(f, 'e', -1, 64)
		// Go pads the exponent to two digits.
		mant, exp, _ := strings.Cut(s, "e")
		sign := exp[:1]
		return mant + "e" + sign + strings.TrimLeft(exp[1:], "0")
	}
	return strconv.FormatFloat(f, 'f', -1, 64)
}

// Unexpected is the SyntaxError for the character at b[i], which need not be
// wrong: body-parser, which takes only objects and arrays, reports any other
// document by its first character.
func Unexpected(b []byte, i int) error {
	return unexpectedCharacter(utf16.Encode([]rune(string(b))), UTF16Len(b[:i]))
}
