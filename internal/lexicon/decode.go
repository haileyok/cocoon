package lexicon

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"sync"

	"github.com/haileyok/cocoon/internal/jsonscan"
)

// Decode decodes a JSON object into dst, a pointer to a struct, by the fields'
// json tags. It is for input a lexicon has checked, and differs from
// encoding/json where that would accept what the reference does not see:
//
//   - names match exactly, not regardless of case
//   - of a property given twice the last counts, whole, where encoding/json
//     merges two objects
//   - a number such as 1.0 or 1e3 is an integer
//   - a pointer field is nil if the property is absent or null. Use
//     json.RawMessage to tell those apart.
//
// Fields may be strings, bools, integers, slices, structs, pointers to those,
// json.RawMessage (a slice of raw, not a copy) and any. A field's type has to
// fit the lexicon's; the first request finds out otherwise, so test one.
func Decode(raw []byte, dst any) error {
	v := reflect.ValueOf(dst)
	if v.Kind() != reflect.Pointer || v.Elem().Kind() != reflect.Struct {
		panic(fmt.Sprintf("lexicon: cannot decode into %T", dst))
	}
	return decodeStruct(raw, v.Elem())
}

type fieldPlan struct {
	name  string
	index int
}

var plans sync.Map // reflect.Type → []fieldPlan

func planFor(t reflect.Type) []fieldPlan {
	if p, ok := plans.Load(t); ok {
		return p.([]fieldPlan)
	}
	var plan []fieldPlan
	for i := range t.NumField() {
		f := t.Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if !f.IsExported() || name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		plan = append(plan, fieldPlan{name, i})
	}
	plans.Store(t, plan)
	return plan
}

func decodeStruct(raw []byte, v reflect.Value) error {
	plan := planFor(v.Type())
	it := jsonscan.Object(raw)
	for {
		k, val, ok := it.Next()
		if !ok {
			return nil
		}
		for i := range plan {
			if jsonscan.KeyIs(k, plan[i].name) {
				if err := decodeValue(val, v.Field(plan[i].index)); err != nil {
					return fmt.Errorf("%s: %w", plan[i].name, err)
				}
				break
			}
		}
	}
}

var (
	rawMessageType  = reflect.TypeFor[json.RawMessage]()
	unmarshalerType = reflect.TypeFor[json.Unmarshaler]()
)

func decodeValue(raw []byte, v reflect.Value) error {
	if v.Type() == rawMessageType {
		v.SetBytes(raw[:len(raw):len(raw)])
		return nil
	}
	if raw[0] == 'n' {
		v.SetZero()
		return nil
	}
	if v.CanAddr() && v.Addr().Type().Implements(unmarshalerType) {
		return v.Addr().Interface().(json.Unmarshaler).UnmarshalJSON(raw)
	}
	switch k := v.Kind(); k {
	case reflect.Pointer:
		p := reflect.New(v.Type().Elem())
		v.Set(p)
		return decodeValue(raw, p.Elem())
	case reflect.String:
		if raw[0] != '"' {
			break
		}
		v.SetString(jsonscan.String(raw))
		return nil
	case reflect.Bool:
		if raw[0] != 't' && raw[0] != 'f' {
			break
		}
		v.SetBool(raw[0] == 't')
		return nil
	case reflect.Int, reflect.Int64, reflect.Int32:
		if raw[0] != '-' && !jsonscan.IsDigit(raw[0]) {
			break
		}
		n := int64(jsonscan.Number(raw))
		if v.OverflowInt(n) {
			break
		}
		v.SetInt(n)
		return nil
	case reflect.Slice:
		if raw[0] != '[' {
			break
		}
		v.Set(reflect.MakeSlice(v.Type(), 0, 4))
		it := jsonscan.Array(raw)
		for val, ok := it.Next(); ok; val, ok = it.Next() {
			v.Grow(1)
			v.SetLen(v.Len() + 1)
			if err := decodeValue(val, v.Index(v.Len()-1)); err != nil {
				return err
			}
		}
		return nil
	case reflect.Struct:
		if raw[0] != '{' {
			break
		}
		v.SetZero() // of a repeated property only the last counts
		return decodeStruct(raw, v)
	case reflect.Interface, reflect.Map:
		v.SetZero()
		return json.Unmarshal(raw, v.Addr().Interface())
	}
	return fmt.Errorf("cannot decode %s into %s", preview(raw), v.Type())
}
