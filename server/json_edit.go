package server

import (
	"encoding/json"
	"errors"

	"github.com/haileyok/cocoon/internal/jsonscan"
)

// jsonObject is an object that is being edited: its members in their order,
// with values that stay encoded. What is not touched keeps its exact bytes.
type jsonObject []jsonMember

type jsonMember struct {
	Name  string
	Value json.RawMessage
}

var errJSONType = errors.New("JSON value is of the wrong type")

// openObject splits an object into its members. Like the rest of jsonscan it
// takes only JSON that jsonscan.Parse has accepted, or a part of it, or
// nothing, which is an error as is any other type of value. The members' values
// point into raw. A repeated name counts once, with its last value.
func openObject(raw json.RawMessage) (jsonObject, error) {
	if len(raw) == 0 || raw[0] != '{' {
		return nil, errJSONType
	}
	obj := jsonObject{}
	var index map[string]int // keeps an object with many members linear
	it := jsonscan.Object(raw)
	for key, value, ok := it.Next(); ok; key, value, ok = it.Next() {
		name := jsonscan.String(key)
		value = value[:len(value):len(value)]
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
		obj = append(obj, jsonMember{Name: name, Value: value})
	}
	return obj, nil
}

// openArray splits an array into its elements, on openObject's terms.
func openArray(raw json.RawMessage) ([]json.RawMessage, error) {
	if len(raw) == 0 || raw[0] != '[' {
		return nil, errJSONType
	}
	items := []json.RawMessage{}
	it := jsonscan.Array(raw)
	for value, ok := it.Next(); ok; value, ok = it.Next() {
		items = append(items, value[:len(value):len(value)])
	}
	return items, nil
}

// Get returns the named member's value, or nil.
func (o jsonObject) Get(name string) json.RawMessage {
	for i := range o {
		if o[i].Name == name {
			return o[i].Value
		}
	}
	return nil
}

// String returns the named member if it is a string.
func (o jsonObject) String(name string) (string, bool) {
	return jsonString(o.Get(name))
}

// Set replaces the named member where it stands, or adds it at the end.
func (o *jsonObject) Set(name string, value json.RawMessage) {
	for i := range *o {
		if (*o)[i].Name == name {
			(*o)[i].Value = value
			return
		}
	}
	*o = append(*o, jsonMember{Name: name, Value: value})
}

// Delete removes the named member.
func (o *jsonObject) Delete(name string) {
	for i := range *o {
		if (*o)[i].Name == name {
			*o = append((*o)[:i:i], (*o)[i+1:]...)
			return
		}
	}
}

// Encode writes the object back.
func (o jsonObject) Encode() json.RawMessage {
	n := 2
	for i := range o {
		n += len(o[i].Name) + len(o[i].Value) + 4
	}
	b := append(make([]byte, 0, n), '{')
	for i := range o {
		if i > 0 {
			b = append(b, ',')
		}
		b = append(jsonscan.AppendString(b, o[i].Name), ':')
		b = append(b, o[i].Value...)
	}
	return append(b, '}')
}

func encodeJSONArray(items []json.RawMessage) json.RawMessage {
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

func quoteJSON(s string) json.RawMessage { return jsonscan.AppendString(nil, s) }

// jsonString decodes a raw value if it is a string.
func jsonString(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	return jsonscan.String(raw), true
}
