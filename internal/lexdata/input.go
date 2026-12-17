package lexdata

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/haileyok/cocoon/internal/cidutil"
	"github.com/jcalabro/atmos/cbor"
	mbase "github.com/multiformats/go-multibase"
)

// Object is a JSON object from client input. Unlike a map it keeps the order
// JavaScript would list the keys in (array indexes ascending, then insertion
// order), because the reference PDS reports the first problem it meets.
type Object struct {
	Fields []Field
}

// Field is one member of an Object.
type Field struct {
	Key   string
	Value any
}

// Get returns a member's value.
func (o *Object) Get(key string) (any, bool) {
	for i := range o.Fields {
		if o.Fields[i].Key == key {
			return o.Fields[i].Value, true
		}
	}
	return nil, false
}

// Set replaces a member's value, or appends the member.
func (o *Object) Set(key string, v any) {
	for i := range o.Fields {
		if o.Fields[i].Key == key {
			o.Fields[i].Value = v
			return
		}
	}
	o.Fields = append(o.Fields, Field{key, v})
}

// InputError is client data that breaks the atproto data model. The text is
// the reference PDS's, and is meant for the client.
type InputError string

func (e InputError) Error() string { return string(e) }

const (
	// maxInputDepth is how many containers deep a record may nest below its
	// own object.
	maxInputDepth = 256
	// maxCIDStringLen bounds CID strings, as the reference's parseCid does.
	maxCIDStringLen = 128
)

func init() {
	// A record at maxInputDepth, in a CBOR block of its own, must stay
	// readable: atmos's default of 128 levels would refuse it.
	if cbor.MaxDepth < maxInputDepth+8 {
		cbor.MaxDepth = maxInputDepth + 8
	}
}

// ParseInput parses a record from a request for a new write, with the rules
// and error messages of the reference PDS's strict jsonToLex. Values are nil,
// bool, int64, string, []any, *Object, CIDLink and Bytes; a blob stays an
// *Object whose ref is a CIDLink. Strings hold a lone UTF-16 surrogate, which
// JSON can escape, as the three bytes UTF-8 would use for it.
func ParseInput(raw []byte) (any, error) {
	p := jsonParser{buf: raw}
	p.space()
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	if p.space(); p.pos != len(p.buf) {
		return nil, p.syntax()
	}
	return inputValue(v, 0)
}

// inputValue applies the data model to parsed JSON, in place. The order of
// the checks decides which of several problems is reported.
func inputValue(v any, depth int) (any, error) {
	switch x := v.(type) {
	case float64:
		return nil, InputError("Invalid number (got " + FormatJSNumber(x) + ")")
	case []any:
		if depth > maxInputDepth {
			return nil, InputError("Input is too deeply nested")
		}
		if len(x) > MaxCBORContainerLen {
			return nil, InputError(fmt.Sprintf("Array is too long (length %d)", len(x)))
		}
		for i, e := range x {
			var err error
			if x[i], err = inputValue(e, depth+1); err != nil {
				return nil, err
			}
		}
	case *Object:
		if special, err := inputSpecial(x); special != nil || err != nil {
			return special, err
		}
		if depth > maxInputDepth {
			return nil, InputError("Input is too deeply nested")
		}
		if len(x.Fields) > MaxCBORContainerLen {
			return nil, InputError("Object has too many entries")
		}
		for i := range x.Fields {
			f := &x.Fields[i]
			if f.Key == "__proto__" {
				return nil, InputError(`Forbidden "__proto__" key`)
			}
			if len(f.Key) > MaxObjectKeyLen {
				start := QuoteJS(utf16Prefix(f.Key, 10))
				return nil, InputError("Object key is too long (" + start[:len(start)-1] + `…")`)
			}
			var err error
			if f.Value, err = inputValue(f.Value, depth+1); err != nil {
				return nil, err
			}
		}
	}
	return v, nil
}

// inputSpecial reads $link, $bytes and blob objects. It returns nil, nil for
// an ordinary object.
func inputSpecial(o *Object) (any, error) {
	if v, ok := o.Get("$link"); ok {
		if s, ok := v.(string); ok && len(o.Fields) == 1 {
			if c, ok := parseInputLink(s); ok {
				return CIDLink(c), nil
			}
		}
		return nil, InputError("Invalid $link object")
	}
	if v, ok := o.Get("$bytes"); ok {
		if s, ok := v.(string); ok && len(o.Fields) == 1 {
			if b, ok := decodeInputBase64(s); ok {
				return Bytes(b), nil
			}
		}
		return nil, InputError("Invalid $bytes object")
	}
	t, ok := o.Get("$type")
	if !ok {
		return nil, nil
	}
	switch t := t.(type) {
	case string:
		if t == "blob" {
			if !inputBlob(o) {
				return nil, InputError("Invalid blob object")
			}
			return o, nil
		}
		if t == "" {
			return nil, InputError("Empty $type property")
		}
		return nil, nil
	case bool:
		return nil, InputError("Invalid $type property (boolean)")
	case int64, float64:
		return nil, InputError("Invalid $type property (number)")
	default:
		return nil, InputError("Invalid $type property (object)")
	}
}

// inputBlob checks a blob's fields and turns its ref into a CIDLink.
func inputBlob(o *Object) bool {
	if len(o.Fields) != 4 {
		return false
	}
	var ref *Field
	for i := range o.Fields {
		f := &o.Fields[i]
		switch f.Key {
		case "$type":
		case "mimeType":
			if s, ok := f.Value.(string); !ok || !strings.Contains(s, "/") {
				return false
			}
		case "size":
			if n, ok := f.Value.(int64); !ok || n < 0 {
				return false
			}
		case "ref":
			ref = f
		default:
			return false
		}
	}
	if ref == nil {
		return false
	}
	link, ok := ref.Value.(*Object)
	if !ok || len(link.Fields) != 1 || link.Fields[0].Key != "$link" {
		return false
	}
	s, ok := link.Fields[0].Value.(string)
	if !ok {
		return false
	}
	c, ok := parseInputLink(s)
	if !ok || c.Codec() != cbor.CodecRaw {
		return false
	}
	ref.Value = CIDLink(c)
	return true
}

// IsBlob reports whether an object from ParseInput is a blob reference.
func (o *Object) IsBlob() bool {
	t, _ := o.Get("$type")
	return t == "blob"
}

// parseInputLink parses a link's CID. The reference reads base32, base58btc
// and base36, and takes the CIDs atproto uses: version 1, SHA-256, dag-cbor
// or raw.
func parseInputLink(s string) (cbor.CID, bool) {
	if s == "" || len(s) > maxCIDStringLen {
		return cbor.CID{}, false
	}
	switch s[0] {
	case 'b':
		c, err := cbor.ParseCIDString(s)
		return c, err == nil
	case 'k':
		if strings.ToLower(s) != s {
			return cbor.CID{}, false
		}
	case 'z':
	default:
		return cbor.CID{}, false
	}
	_, data, err := mbase.Decode(s)
	if err != nil {
		return cbor.CID{}, false
	}
	c, err := cbor.ParseCIDBytes(data)
	return c, err == nil
}

// decodeInputBase64 decodes as Node's Buffer does after the reference's
// length checks: either alphabet, padding optional, trailing bits ignored.
func decodeInputBase64(s string) ([]byte, bool) {
	body := strings.TrimSuffix(strings.TrimSuffix(s, "="), "=")
	pad := len(s) - len(body)
	switch len(body) % 4 {
	case 0:
		if pad > 0 {
			return nil, false
		}
	case 1:
		return nil, false
	case 3:
		if pad > 1 {
			return nil, false
		}
	}
	out := make([]byte, 0, len(body)*3/4)
	var acc uint32
	bits := 0
	for i := 0; i < len(body); i++ {
		var d byte
		switch c := body[i]; {
		case c >= 'A' && c <= 'Z':
			d = c - 'A'
		case c >= 'a' && c <= 'z':
			d = c - 'a' + 26
		case c >= '0' && c <= '9':
			d = c - '0' + 52
		case c == '+' || c == '-':
			d = 62
		case c == '/' || c == '_':
			d = 63
		default:
			return nil, false
		}
		acc = acc<<6 | uint32(d)
		if bits += 6; bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits))
		}
	}
	return out, true
}

// EncodeInput writes a value from ParseInput as DAG-CBOR.
func EncodeInput(v any) ([]byte, error) {
	b, err := appendInput(make([]byte, 0, 512), v)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxCBORRecordSize {
		return nil, InputError(fmt.Sprintf("Record too large: %d bytes, max %d", len(b), MaxCBORRecordSize))
	}
	return b, nil
}

func appendInput(b []byte, v any) ([]byte, error) {
	switch x := v.(type) {
	case nil:
		return cbor.AppendNull(b), nil
	case bool:
		return cbor.AppendBool(b, x), nil
	case int64:
		return cbor.AppendInt(b, x), nil
	case string:
		return cbor.AppendText(b, wellFormed(x)), nil
	case Bytes:
		return cbor.AppendBytes(b, x), nil
	case CIDLink:
		c := x.CID()
		return cbor.AppendCIDLink(b, &c), nil
	case []any:
		b = cbor.AppendArrayHeader(b, uint64(len(x)))
		for _, e := range x {
			var err error
			if b, err = appendInput(b, e); err != nil {
				return nil, err
			}
		}
		return b, nil
	case *Object:
		var stack [16]Field
		fields := append(stack[:0], x.Fields...)
		for i := range fields {
			fields[i].Key = wellFormed(fields[i].Key)
		}
		slices.SortFunc(fields, func(a, b Field) int { return cbor.CompareCBORKeys(a.Key, b.Key) })
		b = cbor.AppendMapHeader(b, uint64(len(fields)))
		for i, f := range fields {
			if i > 0 && fields[i-1].Key == f.Key {
				// Two keys that differ only in a lone surrogate.
				return nil, InputError("Duplicate object key")
			}
			b = cbor.AppendTextKey(b, f.Key)
			var err error
			if b, err = appendInput(b, f.Value); err != nil {
				return nil, err
			}
		}
		return b, nil
	}
	return nil, fmt.Errorf("lexdata: cannot encode %T", v)
}

// wellFormed replaces lone surrogates by U+FFFD, as UTF-8 encoders do.
func wellFormed(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		if isSurrogate(s, i) {
			b.WriteRune(utf8.RuneError)
			i += 3
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		b.WriteRune(r)
		i += n
	}
	return b.String()
}

// isSurrogate reports whether a lone surrogate starts at s[i].
func isSurrogate(s string, i int) bool {
	return i+2 < len(s) && s[i] == 0xed && s[i+1]&0xe0 == 0xa0 && s[i+2]&0xc0 == 0x80
}

// UTF16Len is the length JavaScript reports for s.
func UTF16Len(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c < 0x80 || c >= 0xc0 && c < 0xf0:
			n++
		case c >= 0xf0:
			n += 2
		}
	}
	return n
}

// utf16Prefix is JavaScript's s.slice(0, n). Cutting a surrogate pair leaves
// a lone one.
func utf16Prefix(s string, n int) string {
	for i, c := 0, 0; i < len(s); {
		if c == n {
			return s[:i]
		}
		if isSurrogate(s, i) {
			i, c = i+3, c+1
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r > 0xffff {
			if c+2 > n {
				return s[:i] + string(appendUnit(nil, rune(0xd800+(r-0x10000)>>10)))
			}
			c++
		}
		i, c = i+size, c+1
	}
	return s
}

// QuoteJS is JavaScript's JSON.stringify for a string.
func QuoteJS(s string) string {
	const hex = "0123456789abcdef"
	b := make([]byte, 0, len(s)+2)
	b = append(b, '"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '"' || c == '\\':
			b = append(b, '\\', c)
		case c == '\b':
			b = append(b, `\b`...)
		case c == '\f':
			b = append(b, `\f`...)
		case c == '\n':
			b = append(b, `\n`...)
		case c == '\r':
			b = append(b, `\r`...)
		case c == '\t':
			b = append(b, `\t`...)
		case c < 0x20:
			b = append(b, '\\', 'u', '0', '0', hex[c>>4], hex[c&15])
		case isSurrogate(s, i):
			u := uint16(0xd000) | uint16(s[i+1]&0x3f)<<6 | uint16(s[i+2]&0x3f)
			b = append(b, '\\', 'u', hex[u>>12], hex[u>>8&15], hex[u>>4&15], hex[u&15])
			i += 2
		default:
			b = append(b, c)
		}
	}
	return string(append(b, '"'))
}

// FormatJSNumber is JavaScript's String(f).
func FormatJSNumber(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	case math.IsNaN(f):
		return "NaN"
	}
	if a := math.Abs(f); f == 0 {
		return "0"
	} else if a >= 1e-6 && a < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	// Go pads the exponent to two digits, JavaScript does not.
	s := strconv.FormatFloat(f, 'e', -1, 64)
	mant, exp, _ := strings.Cut(s, "e")
	return mant + "e" + exp[:1] + strings.TrimLeft(exp[1:], "0")
}

// jsonParser reads JSON into nil, bool, int64, float64, string, []any and
// *Object. A number is an int64 if it is a safe integer, else a float64.
type jsonParser struct {
	buf []byte
	pos int
}

// maxJSONDepth bounds the parser's recursion, as encoding/json's does.
const maxJSONDepth = 10000

var errJSONSyntax = errors.New("invalid JSON")

func (p *jsonParser) syntax() error {
	return fmt.Errorf("%w at offset %d", errJSONSyntax, p.pos)
}

func (p *jsonParser) space() {
	for p.pos < len(p.buf) {
		switch p.buf[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *jsonParser) peek() byte {
	if p.pos < len(p.buf) {
		return p.buf[p.pos]
	}
	return 0
}

func (p *jsonParser) literal(s string, v any) (any, error) {
	if !bytes.HasPrefix(p.buf[p.pos:], []byte(s)) {
		return nil, p.syntax()
	}
	p.pos += len(s)
	return v, nil
}

func (p *jsonParser) value(depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, InputError("Input is too deeply nested")
	}
	switch c := p.peek(); c {
	case '{':
		return p.object(depth)
	case '[':
		return p.array(depth)
	case '"':
		return p.string()
	case 't':
		return p.literal("true", true)
	case 'f':
		return p.literal("false", false)
	case 'n':
		return p.literal("null", nil)
	default:
		return p.number()
	}
}

func (p *jsonParser) array(depth int) (any, error) {
	p.pos++
	out := []any{}
	if p.space(); p.peek() == ']' {
		p.pos++
		return out, nil
	}
	for {
		p.space()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		p.space()
		switch p.peek() {
		case ',':
			p.pos++
		case ']':
			p.pos++
			return out, nil
		default:
			return nil, p.syntax()
		}
	}
}

func (p *jsonParser) object(depth int) (any, error) {
	p.pos++
	o := &Object{}
	if p.space(); p.peek() == '}' {
		p.pos++
		return o, nil
	}
	// seen replaces the linear search for repeated keys in a large object.
	var seen map[string]int
	indexes := false
	for {
		p.space()
		if p.peek() != '"' {
			return nil, p.syntax()
		}
		key, err := p.string()
		if err != nil {
			return nil, err
		}
		if p.space(); p.peek() != ':' {
			return nil, p.syntax()
		}
		p.pos++
		p.space()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		// A repeated key keeps its first place and takes the last value.
		at := -1
		if seen == nil {
			at = slices.IndexFunc(o.Fields, func(f Field) bool { return f.Key == key })
		} else if i, ok := seen[key]; ok {
			at = i
		}
		if at >= 0 {
			o.Fields[at].Value = v
		} else {
			o.Fields = append(o.Fields, Field{key, v})
			_, isIndex := arrayIndex(key)
			indexes = indexes || isIndex
			switch n := len(o.Fields); {
			case seen != nil:
				seen[key] = n - 1
			case n == 32:
				seen = make(map[string]int, 2*n)
				for i, f := range o.Fields {
					seen[f.Key] = i
				}
			}
		}
		p.space()
		switch p.peek() {
		case ',':
			p.pos++
		case '}':
			p.pos++
			if indexes {
				slices.SortStableFunc(o.Fields, compareIndexes)
			}
			return o, nil
		default:
			return nil, p.syntax()
		}
	}
}

// arrayIndex reads a key JavaScript treats as an array index.
func arrayIndex(key string) (uint64, bool) {
	if key == "" || len(key) > 10 || key[0] < '0' || key[0] > '9' || key[0] == '0' && len(key) > 1 {
		return 0, false
	}
	n, err := strconv.ParseUint(key, 10, 64)
	return n, err == nil && n < math.MaxUint32
}

// compareIndexes puts array indexes first, ascending.
func compareIndexes(a, b Field) int {
	x, xok := arrayIndex(a.Key)
	y, yok := arrayIndex(b.Key)
	switch {
	case xok && yok:
		return int(int64(x) - int64(y))
	case xok:
		return -1
	case yok:
		return 1
	}
	return 0
}

func (p *jsonParser) number() (any, error) {
	start := p.pos
	digits := func() bool {
		from := p.pos
		for c := p.peek(); c >= '0' && c <= '9'; c = p.peek() {
			p.pos++
		}
		return p.pos > from
	}
	if p.peek() == '-' {
		p.pos++
	}
	if p.peek() == '0' {
		p.pos++
	} else if !digits() {
		return nil, p.syntax()
	}
	plain := true
	if p.peek() == '.' {
		plain = false
		p.pos++
		if !digits() {
			return nil, p.syntax()
		}
	}
	if c := p.peek(); c == 'e' || c == 'E' {
		plain = false
		p.pos++
		if c := p.peek(); c == '+' || c == '-' {
			p.pos++
		}
		if !digits() {
			return nil, p.syntax()
		}
	}
	text := string(p.buf[start:p.pos])
	if plain && len(text) <= 15 {
		n, err := strconv.ParseInt(text, 10, 64)
		return n, err
	}
	// Out of range gives ±Inf, as in JavaScript.
	f, err := strconv.ParseFloat(text, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return nil, p.syntax()
	}
	if f == math.Trunc(f) && math.Abs(f) <= maxSafeInteger {
		return int64(f), nil
	}
	return f, nil
}

func (p *jsonParser) string() (string, error) {
	p.pos++
	start := p.pos
	ascii := true
	for p.pos < len(p.buf) {
		c := p.buf[p.pos]
		if c == '"' {
			s := p.buf[start:p.pos]
			p.pos++
			if ascii {
				return string(s), nil
			}
			return strings.ToValidUTF8(string(s), "\ufffd"), nil
		}
		if c == '\\' {
			return p.escaped(start)
		}
		if c < 0x20 {
			return "", p.syntax()
		}
		ascii = ascii && c < utf8.RuneSelf
		p.pos++
	}
	return "", p.syntax()
}

// escaped reads the rest of a string that has an escape, at p.pos.
func (p *jsonParser) escaped(start int) (string, error) {
	out := append(make([]byte, 0, p.pos-start+32), p.buf[start:p.pos]...)
	for p.pos < len(p.buf) {
		c := p.buf[p.pos]
		switch {
		case c == '"':
			p.pos++
			return string(replaceInvalid(out)), nil
		case c < 0x20:
			return "", p.syntax()
		case c != '\\':
			out = append(out, c)
			p.pos++
			continue
		}
		p.pos++
		c = p.peek()
		p.pos++
		switch c {
		case '"', '\\', '/':
			out = append(out, c)
		case 'b':
			out = append(out, '\b')
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'u':
			r, ok := p.hex4()
			if !ok {
				return "", p.syntax()
			}
			if r >= 0xd800 && r < 0xdc00 && p.peek() == '\\' && p.pos+1 < len(p.buf) && p.buf[p.pos+1] == 'u' {
				at := p.pos
				p.pos += 2
				low, ok := p.hex4()
				if !ok {
					return "", p.syntax()
				}
				if low >= 0xdc00 && low < 0xe000 {
					r = 0x10000 + (r-0xd800)<<10 + (low - 0xdc00)
				} else {
					p.pos = at
				}
			}
			out = appendUnit(out, r)
		default:
			return "", p.syntax()
		}
	}
	return "", p.syntax()
}

func (p *jsonParser) hex4() (rune, bool) {
	if p.pos+4 > len(p.buf) {
		return 0, false
	}
	var r rune
	for _, c := range p.buf[p.pos : p.pos+4] {
		switch {
		case c >= '0' && c <= '9':
			r = r<<4 | rune(c-'0')
		case c >= 'a' && c <= 'f':
			r = r<<4 | rune(c-'a'+10)
		case c >= 'A' && c <= 'F':
			r = r<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	p.pos += 4
	return r, true
}

// appendUnit appends r as UTF-8, and a surrogate in the same bit layout.
func appendUnit(b []byte, r rune) []byte {
	if r >= 0xd800 && r < 0xe000 {
		return append(b, 0xe0|byte(r>>12), 0x80|byte(r>>6)&0x3f, 0x80|byte(r)&0x3f)
	}
	return utf8.AppendRune(b, r)
}

// replaceInvalid replaces bytes that are not UTF-8, keeping the surrogates
// appendUnit wrote.
func replaceInvalid(b []byte) []byte {
	if utf8.Valid(b) {
		return b
	}
	out := make([]byte, 0, len(b))
	s := string(b)
	for i := 0; i < len(s); {
		if isSurrogate(s, i) {
			out = append(out, s[i:i+3]...)
			i += 3
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		out = utf8.AppendRune(out, r)
		i += n
	}
	return out
}

// legacyBlobCID returns the CID of an object DecodeStoredRecord would read as
// a legacy blob, {"cid", "mimeType"}. The reference is a little narrower (the
// CID must be raw and in its usual text form) and stores the rest as plain
// objects, or answers 500; here those would come back changed, or be counted
// as references to blobs, so they are refused too.
func (o *Object) legacyBlobCID() (string, bool) {
	if len(o.Fields) != 2 {
		return "", false
	}
	mime, _ := o.Get("mimeType")
	if _, ok := mime.(string); !ok {
		return "", false
	}
	v, _ := o.Get("cid")
	switch c := v.(type) {
	case string:
		_, err := cidutil.Parse(c)
		return c, err == nil || cidutil.IsUnsupported(err)
	case CIDLink:
		return c.String(), true
	case Bytes:
		k, err := cidutil.CastKey(c)
		return k.String(), err == nil
	}
	return "", false
}

// ValidCIDString reports whether s is a CID in the text form the reference
// writes: base58btc for version 0, base32 for version 1, any codec and hash.
func ValidCIDString(s string) bool {
	if len(s) > maxCIDStringLen || s == "" || s[0] != 'b' && s[0] != 'Q' {
		return false
	}
	k, err := cidutil.DecodeKey(s)
	return err == nil && k.String() == s
}

// LegacyBlobError refuses a blob in the {"cid", "mimeType"} form.
func LegacyBlobError(cid string) error {
	return InputError("Legacy blobs are not allowed (" + cid + ")")
}

// InputBlobs returns the blobs a record from ParseInput names, or an error if
// one has the legacy form. It walks the record from the end, as the
// reference does, so the same one of several problems is reported.
func InputBlobs(v any) ([]Blob, error) {
	switch x := v.(type) {
	case []any:
		return inputBlobsReverse(len(x), func(i int) any { return x[i] })
	case *Object:
		if x.IsBlob() {
			mime, _ := x.Get("mimeType")
			size, _ := x.Get("size")
			ref, _ := x.Get("ref")
			b := Blob{}
			b.MimeType, _ = mime.(string)
			b.Size, _ = size.(int64)
			b.Ref, _ = ref.(CIDLink)
			return []Blob{b}, nil
		}
		if cid, ok := x.legacyBlobCID(); ok {
			return nil, LegacyBlobError(cid)
		}
		return inputBlobsReverse(len(x.Fields), func(i int) any { return x.Fields[i].Value })
	}
	return nil, nil
}

func inputBlobsReverse(n int, at func(int) any) ([]Blob, error) {
	var out []Blob
	for i := n - 1; i >= 0; i-- {
		blobs, err := InputBlobs(at(i))
		if err != nil {
			return nil, err
		}
		out = append(out, blobs...)
	}
	return out, nil
}
