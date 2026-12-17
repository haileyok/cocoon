package lexicon

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
)

type agreeInner struct {
	A   string          `json:"a"`
	B   []string        `json:"b"`
	Any any             `json:"any"`
	Raw json.RawMessage `json:"-"`
}

type agreeBody struct {
	S     string         `json:"s"`
	Inner agreeInner     `json:"inner"`
	Ptr   *agreeInner    `json:"ptr"`
	List  []agreeInner   `json:"list"`
	Map   map[string]any `json:"map"`
	Any   any            `json:"any"`
}

// Of keys that are repeated, or differ only in case or in escapes, the decoder
// has to take the one that JSON.parse, and so the lexicon check, takes.
func TestDecodeReadsTheCheckedValue(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	key := func(name string) string {
		switch rng.IntN(6) {
		case 0:
			return `"` + strings.ToUpper(name) + `"`
		case 1:
			return fmt.Sprintf(`"\u%04x%s"`, name[0], name[1:])
		}
		return `"` + name + `"`
	}
	var inner func() string
	str := func() string { return fmt.Sprintf(`"%c"`, 'a'+rng.IntN(26)) }
	object := func(fields ...func() string) string {
		var members []string
		for range rng.IntN(7) {
			members = append(members, fields[rng.IntN(len(fields))]())
		}
		return "{" + strings.Join(members, ",") + "}"
	}
	inner = func() string {
		return object(
			func() string { return key("a") + ":" + str() },
			func() string { return key("b") + ":[" + str() + "]" },
			func() string { return key("any") + `:{` + key("x") + ":" + str() + "," + key("x") + ":" + str() + "}" },
		)
	}
	for range 20000 {
		doc := object(
			func() string { return key("s") + ":" + str() },
			func() string { return key("inner") + ":" + inner() },
			func() string { return key("ptr") + ":" + inner() },
			func() string { return key("list") + ":[" + inner() + "," + inner() + "]" },
			func() string { return key("map") + ":" + inner() },
			func() string { return key("any") + ":" + inner() },
		)
		var parsed any
		if err := json.Unmarshal([]byte(doc), &parsed); err != nil {
			t.Fatal(err)
		}
		plain, _ := json.Marshal(parsed)
		var got, want agreeBody
		if err := Decode([]byte(doc), &got); err != nil {
			t.Fatal(err)
		}
		if err := Decode(plain, &want); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s\ndecodes to %+v\nwant       %+v", doc, got, want)
		}
	}
}
