package rawjson

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
)

func TestObjectKeepsUntouchedBytes(t *testing.T) {
	obj, err := ParseObject([]byte(` { "b" : 1.50 , "a" : { "x":  [1, 2] } , "esc\u0061pe" : "\u2028<>" } `))
	if err != nil {
		t.Fatal(err)
	}
	obj.Set("a", json.RawMessage(`null`))
	obj.Set("new", Quote("<\u2028\n"))
	obj.Delete("missing")
	want := "{\"b\":1.50,\"a\":null,\"escape\":\"\\u2028<>\",\"new\":\"<\u2028\\n\"}"
	if got := string(obj.Encode()); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	obj.Delete("b")
	if obj.Get("b") != nil || obj[0].Name != "a" {
		t.Fatalf("delete left %+v", obj)
	}
}

func TestRepeatedNameLastWins(t *testing.T) {
	for _, n := range []int{1, 15, 16, 17, 40} {
		var b strings.Builder
		b.WriteString(`{`)
		for i := range n {
			b.WriteString(`"k` + strconv.Itoa(i) + `":0,`)
		}
		b.WriteString(`"k0":1}`)
		obj, err := ParseObject([]byte(b.String()))
		if err != nil || len(obj) != n || string(obj.Get("k0")) != "1" {
			t.Fatalf("%d members: got %d, k0=%s, err %v", n, len(obj), obj.Get("k0"), err)
		}
	}
}

func TestParseRejects(t *testing.T) {
	for _, in := range []string{``, `null`, `[]`, `{`, `{"a"}`, `{"a":1,}`, `{"a":1} x`, `{} {}`, `"x"`} {
		if obj, err := ParseObject([]byte(in)); err == nil {
			t.Errorf("ParseObject(%q) = %v, want an error", in, obj)
		}
	}
	for _, in := range []string{``, `null`, `{}`, `[`, `[1,]`, `[] 1`} {
		if items, err := ParseArray([]byte(in)); err == nil {
			t.Errorf("ParseArray(%q) = %v, want an error", in, items)
		}
	}
}
