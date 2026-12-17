// Package lexcheck checks a JSON request body against a lexicon definition the
// way the reference PDS does: the same values pass, defaults are filled in, and
// the first problem is reported in the same words.
package lexcheck

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/haileyok/cocoon/internal/rawjson"
	"github.com/jcalabro/atmos"
	"github.com/rivo/uniseg"
)

// Schema checks a value, which has to be valid JSON, and returns it with
// defaults filled in. path is where the value is, such as "$.preferences[0]".
type Schema func(v json.RawMessage, path string) (json.RawMessage, error)

// Check checks a whole body.
func (s Schema) Check(v json.RawMessage) (json.RawMessage, error) {
	return s(v, "$")
}

// Field is one property of an Object.
type Field struct {
	name     string
	schema   Schema
	optional bool
	def      json.RawMessage
}

// Required is a property that has to be present.
func Required(name string, s Schema) Field { return Field{name: name, schema: s} }

// Optional is a property that may be absent.
func Optional(name string, s Schema) Field { return Field{name: name, schema: s, optional: true} }

// Default is a property that is added with value def when absent.
func Default(name string, s Schema, def string) Field {
	return Field{name: name, schema: s, optional: true, def: json.RawMessage(def)}
}

// Object checks the named properties in order, and leaves others alone.
func Object(fields ...Field) Schema {
	return func(v json.RawMessage, path string) (json.RawMessage, error) {
		if kind(v) != '{' {
			return nil, typeError("object", v, path)
		}
		obj, err := rawjson.ParseObject(v)
		if err != nil {
			return nil, err
		}
		changed := false
		for _, f := range fields {
			old := obj.Get(f.name)
			if old == nil {
				switch {
				case !f.optional:
					return nil, fmt.Errorf("Missing required key %q at %s", f.name, path)
				case f.def != nil:
					obj.Set(f.name, f.def)
					changed = true
				}
				continue
			}
			checked, err := f.schema(old, path+pathKey(f.name))
			if err != nil {
				return nil, err
			}
			if !same(checked, old) {
				obj.Set(f.name, checked)
				changed = true
			}
		}
		if !changed {
			return v, nil
		}
		return obj.Encode(), nil
	}
}

// Typed is an Object whose $type, when present, has to be name.
func Typed(name string, fields ...Field) Schema {
	object := Object(fields...)
	return func(v json.RawMessage, path string) (json.RawMessage, error) {
		if kind(v) == '{' {
			obj, err := rawjson.ParseObject(v)
			if err != nil {
				return nil, err
			}
			if t := obj.Get("$type"); t != nil {
				if got, ok := rawjson.String(t); !ok || got != name {
					return nil, fmt.Errorf("Expected %s (got %s) at %s.$type", rawjson.Quote(name), preview(t), path)
				}
			}
		}
		return object(v, path)
	}
}

// OpenUnion checks an object against the schema its $type names, and accepts
// any other $type as it is.
func OpenUnion(types map[string]Schema) Schema {
	return func(v json.RawMessage, path string) (json.RawMessage, error) {
		if kind(v) != '{' {
			return nil, typeError(`an object which includes the "$type" property`, v, path)
		}
		obj, err := rawjson.ParseObject(v)
		if err != nil {
			return nil, err
		}
		t := obj.Get("$type")
		if t == nil {
			return nil, typeError(`an object which includes the "$type" property`, v, path)
		}
		name, ok := rawjson.String(t)
		if !ok {
			return nil, typeError("string", t, path+".$type")
		}
		if schema, ok := types[name]; ok {
			return schema(v, path)
		}
		return v, nil
	}
}

// Array checks each element. A maxLen of 0 is no limit.
func Array(item Schema, maxLen int) Schema {
	return func(v json.RawMessage, path string) (json.RawMessage, error) {
		if kind(v) != '[' {
			return nil, typeError("array", v, path)
		}
		items, err := rawjson.ParseArray(v)
		if err != nil {
			return nil, err
		}
		if maxLen > 0 && len(items) > maxLen {
			return nil, tooBig("array", maxLen, len(items), path)
		}
		changed := false
		for i, old := range items {
			checked, err := item(old, path+"["+strconv.Itoa(i)+"]")
			if err != nil {
				return nil, err
			}
			if !same(checked, old) {
				items[i], changed = checked, true
			}
		}
		if !changed {
			return v, nil
		}
		return rawjson.EncodeArray(items), nil
	}
}

// Boolean is true or false.
func Boolean(v json.RawMessage, path string) (json.RawMessage, error) {
	if k := kind(v); k != 't' && k != 'f' {
		return nil, typeError("boolean", v, path)
	}
	return v, nil
}

// Integer is a whole number that a JavaScript number holds exactly.
func Integer(v json.RawMessage, path string) (json.RawMessage, error) {
	if kind(v) == '0' {
		f, err := strconv.ParseFloat(string(v), 64)
		if err == nil && f == float64(int64(f)) && f >= -(1<<53-1) && f <= 1<<53-1 {
			return v, nil
		}
	}
	return nil, typeError("integer", v, path)
}

// String is any string.
func String(v json.RawMessage, path string) (json.RawMessage, error) {
	if kind(v) != '"' {
		return nil, typeError("string", v, path)
	}
	return v, nil
}

// MaxString is a string of at most maxBytes UTF-8 bytes and, unless it is 0,
// maxGraphemes graphemes.
func MaxString(maxBytes, maxGraphemes int) Schema {
	return func(v json.RawMessage, path string) (json.RawMessage, error) {
		s, ok := rawjson.String(v)
		if !ok {
			return nil, typeError("string", v, path)
		}
		if len(s) > maxBytes {
			return nil, tooBig("string", maxBytes, len(s), path)
		}
		if maxGraphemes > 0 && len(s) > maxGraphemes {
			if n := uniseg.GraphemeClusterCount(s); n > maxGraphemes {
				return nil, tooBig("grapheme", maxGraphemes, n, path)
			}
		}
		return v, nil
	}
}

func format(name string, valid func(string) bool) Schema {
	return func(v json.RawMessage, path string) (json.RawMessage, error) {
		s, ok := rawjson.String(v)
		if !ok {
			return nil, typeError("string", v, path)
		}
		if !valid(s) {
			return nil, fmt.Errorf("Invalid %s (got %s) at %s", name, preview(v), path)
		}
		return v, nil
	}
}

// Strings in the formats the lexicon names.
var (
	DID      = format("DID", func(s string) bool { _, err := atmos.ParseDID(s); return err == nil })
	ATURI    = format("at-uri", func(s string) bool { _, err := atmos.ParseATURI(s); return err == nil })
	Datetime = format("datetime", func(s string) bool { _, err := atmos.ParseDatetime(s); return err == nil })
)

// same reports whether a schema returned the value it was given.
func same(a, b json.RawMessage) bool { return len(a) == len(b) && &a[0] == &b[0] }

func kind(v json.RawMessage) byte {
	if len(v) == 0 {
		return 0
	}
	if v[0] == '-' || (v[0] >= '0' && v[0] <= '9') {
		return '0'
	}
	return v[0]
}

func typeError(want string, v json.RawMessage, path string) error {
	return fmt.Errorf("Expected %s value type (got %s) at %s", want, preview(v), path)
}

func tooBig(what string, limit, got int, path string) error {
	return fmt.Errorf("%s too big (maximum %d, got %d) at %s", what, limit, got, path)
}

func pathKey(name string) string {
	for i, c := range name {
		letter := c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (i == 0 && c == '$')
		if !letter && (i == 0 || c < '0' || c > '9') {
			return "[" + string(rawjson.Quote(name)) + "]"
		}
	}
	return "." + name
}

// preview describes a value in an error: scalars in full, up to 256 UTF-16
// units of a string, and the first two entries of an object or array.
func preview(v json.RawMessage) string {
	switch kind(v) {
	case '"':
		s, _ := rawjson.String(v)
		if len(s) >= 256 {
			if u := utf16.Encode([]rune(s)); len(u) >= 256 {
				s = string(utf16.Decode(u[:255])) + "…"
			}
		}
		return string(rawjson.Quote(s))
	case '[':
		items, _ := rawjson.ParseArray(v)
		return "[" + list(len(items), func(i int) string { return preview(items[i]) }) + "]"
	case '{':
		obj, _ := rawjson.ParseObject(v)
		return "{" + list(len(obj), func(i int) string { return string(rawjson.Quote(obj[i].Name)) + ": ..." }) + "}"
	}
	return string(v)
}

func list(n int, entry func(int) string) string {
	var parts []string
	for i := range min(n, 2) {
		parts = append(parts, entry(i))
	}
	if n > 2 {
		parts = append(parts, "...")
	}
	return strings.Join(parts, ", ")
}
