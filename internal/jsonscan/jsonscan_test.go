package jsonscan

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// TestIterate walks a document with everything that can trip a scanner: space
// everywhere, escaped quotes and brackets in strings, and repeated keys.
func TestIterate(t *testing.T) {
	doc := " { \"a\" : [ 1 , \"]\\\\\" , { } , [] ] ,\n\"\\u0062\" : \"}\\\"{\" , \"a\":null } "
	v, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	it := Object(v)
	for k, v, ok := it.Next(); ok; k, v, ok = it.Next() {
		got = append(got, String(k)+"="+string(v))
		if v[0] == '[' {
			it := Array(v)
			for v, ok := it.Next(); ok; v, ok = it.Next() {
				got = append(got, string(v))
			}
		}
	}
	want := []string{`a=[ 1 , "]\\" , { } , [] ]`, "1", `"]\\"`, "{ }", "[]", `b="}\"{"`, "a=null"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if v, ok := Member(v, "a"); !ok || string(v) != "null" {
		t.Errorf("a = %s, want its last value", v)
	}
	if v, ok := Member(v, "b"); !ok || String(v) != `}"{` {
		t.Errorf("b = %s", v)
	}
	if _, ok := Member(v, "c"); ok {
		t.Error("found a member that is not there")
	}
}

func TestNumbers(t *testing.T) {
	// Each is what String(JSON.parse(x)) gives in JavaScript.
	for raw, want := range map[string]string{
		"0": "0", "-0": "0", "-12": "-12", "1.50": "1.5", "1e3": "1000", "1e21": "1e+21", "123456789012345680000": "123456789012345680000",
		"1e-7": "1e-7", "0.000001": "0.000001", "9007199254740993": "9007199254740992", "1e999": "Infinity", "-1e999": "-Infinity",
		"4294967296": "4294967296", "-1800000000000": "-1800000000000", // more than an int of 32 bits
	} {
		if got := FormatNumber(Number([]byte(raw))); got != want {
			t.Errorf("%s: got %s, want %s", raw, got, want)
		}
	}
}

func TestStringRoundTrip(t *testing.T) {
	for _, s := range []string{"", "<a&b>", "\x00\x1f\"\\/\b\f\n\r\t", "é\u2028😀\uFFFD", "\x7f퟿"} {
		raw := AppendString(nil, s)
		if got := String(raw); got != s {
			t.Errorf("%q came back as %q", s, got)
		}
		var std string
		if err := json.Unmarshal(raw, &std); err != nil || std != s {
			t.Errorf("encoding/json reads %s as %q, %v", raw, std, err)
		}
	}
	// Half a surrogate pair survives, as it does in JavaScript.
	if s := String([]byte(`"\ud83d\ude00\ud83dx\udc00"`)); !HasLoneSurrogate(s) || string(AppendString(nil, s)) != `"😀\ud83dx\udc00"` {
		t.Errorf("lone surrogates became %s", AppendString(nil, s))
	}
	if HasLoneSurrogate("퟿😀") {
		t.Error("found a lone surrogate in well-formed text")
	}
}

// FuzzSyntax checks that Check accepts exactly what encoding/json does,
// except for its nesting limit.
func FuzzSyntax(f *testing.F) {
	for _, s := range []string{`{"a":[1,-2.5e+3,true,false,null,{}]}`, `"\u00e9\ud83d"`, `[`, `01`, `{"a":1,}`, "\"\x00\"", " 1 ", `-`, `1.`, `1e`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 5000 {
			return
		}
		if got, want := Check(b) == nil, json.Valid(b); got != want {
			t.Fatalf("%q: accepted %v, encoding/json %v", b, got, want)
		}
		v, err := Parse(b)
		if err != nil {
			return
		}
		// What the iterators find is what encoding/json finds.
		var want any
		if json.Unmarshal(b, &want) == nil {
			if got := tree(v); !reflect.DeepEqual(got, want) && !strings.Contains(string(b), `\u`) {
				t.Fatalf("%q: got %v, want %v", b, got, want)
			}
		}
	})
}

// tree builds what encoding/json would from the iterators. Like it, the rune
// conversions replace each byte that is not UTF-8 with U+FFFD.
func tree(raw []byte) any {
	switch raw[0] {
	case '{':
		m := map[string]any{}
		it := Object(raw)
		for k, v, ok := it.Next(); ok; k, v, ok = it.Next() {
			m[string([]rune(String(k)))] = tree(v)
		}
		return m
	case '[':
		a := []any{}
		it := Array(raw)
		for v, ok := it.Next(); ok; v, ok = it.Next() {
			a = append(a, tree(v))
		}
		return a
	case '"':
		return string([]rune(String(raw)))
	case 't':
		return true
	case 'f':
		return false
	case 'n':
		return nil
	}
	return Number(raw)
}

func ExampleObject() {
	doc, err := Parse([]byte(`{"posts": [{"uri": "a"}, {"uri": "b"}]}`))
	if err != nil {
		return
	}
	posts, _ := Member(doc, "posts")
	it := Array(posts)
	for post, ok := it.Next(); ok; post, ok = it.Next() {
		uri, _ := Member(post, "uri")
		fmt.Println(String(uri))
	}
	// Output:
	// a
	// b
}
