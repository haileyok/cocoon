// Package rawjson edits JSON one level at a time: an object is a list of
// members in their original order whose values stay encoded, so whatever is not
// touched keeps its exact bytes and is never decoded.
package rawjson

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
)

// decodeOptions accept what JSON.parse accepts: a repeated name is allowed, and
// its last value wins.
var decodeOptions = []jsontext.Options{jsontext.AllowDuplicateNames(true)}

var errTrailing = errors.New("unexpected data after the JSON value")

// Member is one member of an Object.
type Member struct {
	Name  string
	Value json.RawMessage
}

// Object is a JSON object's members, in order.
type Object []Member

// Valid reports whether b is exactly one JSON value.
func Valid(b []byte) bool {
	return jsontext.Value(b).IsValid(decodeOptions...)
}

// Trim removes the white space JSON allows around a value.
func Trim(b []byte) json.RawMessage {
	return bytes.Trim(b, " \t\r\n")
}

// ParseObject splits a JSON object into its members. Their values are slices of
// b.
func ParseObject(b []byte) (Object, error) {
	d := jsontext.NewDecoder(bytes.NewBuffer(b), decodeOptions...)
	if err := open(d, '{'); err != nil {
		return nil, err
	}
	obj := Object{}
	var index map[string]int // keeps an object with many members linear
	for d.PeekKind() != '}' {
		token, err := d.ReadToken()
		if err != nil {
			return nil, err
		}
		name := token.String()
		value, err := next(d, b)
		if err != nil {
			return nil, err
		}
		if len(obj) < 16 {
			obj.Set(name, value)
			continue
		}
		if index == nil {
			index = make(map[string]int, 32)
			for i := range obj {
				index[obj[i].Name] = i
			}
		}
		if i, ok := index[name]; ok {
			obj[i].Value = value
			continue
		}
		index[name] = len(obj)
		obj = append(obj, Member{Name: name, Value: value})
	}
	return obj, finish(d)
}

// ParseArray splits a JSON array into its elements, which are slices of b.
func ParseArray(b []byte) ([]json.RawMessage, error) {
	d := jsontext.NewDecoder(bytes.NewBuffer(b), decodeOptions...)
	if err := open(d, '['); err != nil {
		return nil, err
	}
	items := []json.RawMessage{}
	for d.PeekKind() != ']' {
		v, err := next(d, b)
		if err != nil {
			return nil, err
		}
		items = append(items, v)
	}
	return items, finish(d)
}

// next reads a value and returns it as a slice of b, d's input.
func next(d *jsontext.Decoder, b []byte) (json.RawMessage, error) {
	v, err := d.ReadValue()
	if err != nil {
		return nil, err
	}
	end := d.InputOffset()
	return b[end-int64(len(v)) : end : end], nil
}

func open(d *jsontext.Decoder, want jsontext.Kind) error {
	if got := d.PeekKind(); got != want {
		if _, err := d.ReadToken(); err != nil {
			return err
		}
		return errors.New("unexpected JSON " + got.String())
	}
	_, err := d.ReadToken()
	return err
}

func finish(d *jsontext.Decoder) error {
	if _, err := d.ReadToken(); err != nil {
		return err
	}
	if _, err := d.ReadToken(); err != io.EOF {
		if err == nil {
			return errTrailing
		}
		return err
	}
	return nil
}

// Get returns the named member's value, or nil.
func (o Object) Get(name string) json.RawMessage {
	for i := range o {
		if o[i].Name == name {
			return o[i].Value
		}
	}
	return nil
}

// String returns the named member if it is a string.
func (o Object) String(name string) (string, bool) {
	return String(o.Get(name))
}

// Set replaces the named member where it stands, or adds it at the end.
func (o *Object) Set(name string, value json.RawMessage) {
	for i := range *o {
		if (*o)[i].Name == name {
			(*o)[i].Value = value
			return
		}
	}
	*o = append(*o, Member{Name: name, Value: value})
}

// Delete removes the named member.
func (o *Object) Delete(name string) {
	for i := range *o {
		if (*o)[i].Name == name {
			*o = append((*o)[:i:i], (*o)[i+1:]...)
			return
		}
	}
}

// Encode writes the object back.
func (o Object) Encode() json.RawMessage {
	n := 2
	for i := range o {
		n += len(o[i].Name) + len(o[i].Value) + 4
	}
	b := append(make([]byte, 0, n), '{')
	for i := range o {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, Quote(o[i].Name)...)
		b = append(b, ':')
		b = append(b, o[i].Value...)
	}
	return append(b, '}')
}

// EncodeArray writes the elements as a JSON array.
func EncodeArray(items []json.RawMessage) json.RawMessage {
	n := 2
	for i := range items {
		n += len(items[i]) + 1
	}
	b := append(make([]byte, 0, n), '[')
	for i := range items {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(b, items[i]...)
	}
	return append(b, ']')
}

// Quote encodes s as JSON.stringify does, without HTML escaping.
func Quote(s string) json.RawMessage {
	b, _ := jsontext.AppendQuote(nil, s) // its error is invalid UTF-8, which it replaces
	return b
}

// String decodes a JSON string.
func String(b json.RawMessage) (string, bool) {
	if len(b) == 0 || b[0] != '"' {
		return "", false
	}
	s, err := jsontext.AppendUnquote(nil, b)
	if err != nil {
		return "", false
	}
	return string(s), true
}
