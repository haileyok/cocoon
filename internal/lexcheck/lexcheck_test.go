package lexcheck

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	item := Typed("x.y.z#item", Required("id", String), Default("on", Boolean, "false"))
	schema := Object(
		Required("items", Array(OpenUnion(map[string]Schema{"x.y.z#item": item}), 2)),
		Optional("n", Integer),
		Optional("odd key", MaxString(8, 3)),
		Optional("did", DID), Optional("uri", ATURI), Optional("at", Datetime),
		Optional("ref", item),
	)
	long := strings.Repeat("y", 300)
	for _, tc := range []struct{ in, want, message string }{
		{in: `{"items":[]}`, want: `{"items":[]}`},
		{in: `{"items":[],"n":1.0,"other":[null,1.5]}`, want: `{"items":[],"n":1.0,"other":[null,1.5]}`},
		{in: `{"items":[{"$type":"other","a":1}]}`, want: `{"items":[{"$type":"other","a":1}]}`},
		{in: `{"items":[{"$type":"x.y.z#item","id":"1"}]}`, want: `{"items":[{"$type":"x.y.z#item","id":"1","on":false}]}`},
		// The white space lost in filling in the default is as long as the default.
		{in: `{"items":[{"$type":"x.y.z#item","id":"1"           }]}`, want: `{"items":[{"$type":"x.y.z#item","id":"1","on":false}]}`},
		{in: `{"items":[],"ref":{"id":"1"}}`, want: `{"items":[],"ref":{"id":"1","on":false}}`},
		{in: `{"items":[],"odd key":"👨‍👩‍👧"}`, message: `string too big (maximum 8, got 18) at $["odd key"]`},
		{in: `{"items":[],"odd key":"éée"}`, want: `{"items":[],"odd key":"éée"}`},
		{in: `{"items":[],"odd key":"abcd"}`, message: `grapheme too big (maximum 3, got 4) at $["odd key"]`},
		{in: `[]`, message: `Expected object value type (got []) at $`},
		{in: `{}`, message: `Missing required key "items" at $`},
		{in: `{"items":null}`, message: `Expected array value type (got null) at $.items`},
		{in: `{"items":{"a":1,"b":2,"c":3}}`, message: `Expected array value type (got {"a": ..., "b": ..., ...}) at $.items`},
		{in: `{"items":[1,2,3]}`, message: `array too big (maximum 2, got 3) at $.items`},
		{in: `{"items":[[1,[2],3]]}`, message: `Expected an object which includes the "$type" property value type (got [1, [2], ...]) at $.items[0]`},
		{in: `{"items":[{"$type":5}]}`, message: `Expected string value type (got 5) at $.items[0].$type`},
		{in: `{"items":[],"ref":{"$type":"a","id":"1"}}`, message: `Expected "x.y.z#item" (got "a") at $.ref.$type`},
		{in: `{"items":[],"n":1.5}`, message: `Expected integer value type (got 1.5) at $.n`},
		{in: `{"items":[],"n":9007199254740992}`, message: `Expected integer value type (got 9007199254740992) at $.n`},
		{in: `{"items":[],"n":"` + long + `"}`, message: `Expected integer value type (got "` + long[:255] + `…") at $.n`},
		{in: `{"items":[],"did":"nope"}`, message: `Invalid DID (got "nope") at $.did`},
		{in: `{"items":[],"uri":"nope"}`, message: `Invalid at-uri (got "nope") at $.uri`},
		{in: `{"items":[],"at":"2000-01-01"}`, message: `Invalid datetime (got "2000-01-01") at $.at`},
	} {
		got, err := schema.Check(json.RawMessage(tc.in))
		if tc.message != "" {
			if err == nil || err.Error() != tc.message {
				t.Errorf("%.80s\ngot  %v\nwant %s", tc.in, err, tc.message)
			}
		} else if err != nil || string(got) != tc.want {
			t.Errorf("%.80s\ngot  %s %v\nwant %s", tc.in, got, err, tc.want)
		}
	}
}
