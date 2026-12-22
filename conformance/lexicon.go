package main

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

type lexicons struct{ docs map[string]map[string]any }

func loadLexicons(dirs ...string) (*lexicons, error) {
	l := &lexicons{docs: map[string]map[string]any{}}
	for _, dir := range dirs {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".json") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			var doc map[string]any
			if err := json.Unmarshal(b, &doc); err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			if id, ok := doc["id"].(string); ok {
				l.docs[id] = doc
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return l, nil
}

func dig(v any, keys ...string) any {
	for _, k := range keys {
		m, _ := v.(map[string]any)
		v = m[k]
	}
	return v
}

func (l *lexicons) main(nsid string) map[string]any {
	m, _ := dig(l.docs[nsid], "defs", "main").(map[string]any)
	return m
}

func (l *lexicons) isProcedure(nsid string) bool { return l.main(nsid)["type"] == "procedure" }

// props returns the properties of a method's parameters or of its JSON input.
func (l *lexicons) props(nsid, where string) map[string]any {
	var v any
	if where == "query" {
		v = dig(l.main(nsid), "parameters", "properties")
	} else {
		v = dig(l.main(nsid), "input", "schema", "properties")
	}
	m, _ := v.(map[string]any)
	return m
}

// badFormats are values that violate each string format, and well-formed
// values that name nothing.
var badFormats = map[string][][2]string{
	"did":           {{"not a did", "notadid"}, {"did without method", "did:"}, {"upper case did", "DID:PLC:ABC"}, {"unknown did", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}, {"unsupported did method", "did:key:zQ3sh"}},
	"handle":        {{"not a handle", "not_a_handle"}, {"single label", "handle"}, {"unknown handle", "nobody.nx.zz"}, {"trailing dot", "nobody.nx.zz."}},
	"at-identifier": {{"not an identifier", "not valid!"}, {"unknown did", "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}, {"unknown handle", "nobody.nx.zz"}, {"malformed did", "did:plc"}},
	"nsid":          {{"not an nsid", "notansid"}, {"two segments", "app.bsky"}, {"nsid with slash", "app.bsky.feed/post"}, {"nsid with fragment", "app.bsky.feed.post#main"}, {"unknown nsid", "com.example.unknown"}},
	"cid":           {{"not a cid", "notacid"}, {"cidv0", "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"}, {"unknown cid", "bafyreidfayvfuwqa7qlnopdjiqrxzs6blmoeu4rujcjtnci5beludirz2a"}},
	"at-uri":        {{"not an at-uri", "https://example.com"}, {"at-uri with bad did", "at://nope/app.bsky.feed.post/x"}},
	"record-key":    {{"rkey with slash", "a/b"}, {"rkey dot", "."}, {"rkey too long", strings.Repeat("a", 513)}, {"rkey with space", "a b"}},
	"tid":           {{"not a tid", "nottid"}},
	"datetime":      {{"not a datetime", "yesterday"}, {"date only", "2026-01-01"}, {"datetime without zone", "2026-01-01T00:00:00"}},
	"uri":           {{"not a uri", "not a uri"}},
	"space-ref":     {{"not a space ref", "at://x/y/z"}, {"unknown space", "at:space/did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/com.example.group/none"}},
	"language":      {{"not a language", "!!"}},
}

// queryMutants returns variations of a valid value for one query parameter:
// a description and the raw query text to send in its place.
func queryMutants(name, valid string, prop map[string]any) [][2]string {
	kv := func(v string) string { return name + "=" + v }
	out := [][2]string{{"empty " + name, kv("")}}
	if valid != "" {
		out = append(out, [2]string{"missing " + name, ""},
			[2]string{"duplicate " + name, kv(valid) + "&" + kv(valid)},
			[2]string{"bracketed " + name, name + "[]=" + valid})
	}
	typ, _ := prop["type"].(string)
	if items, ok := prop["items"].(map[string]any); ok && typ == "array" {
		prop = items
		typ, _ = prop["type"].(string)
	}
	num := func(k string) (int64, bool) {
		f, ok := prop[k].(float64)
		return int64(f), ok
	}
	switch typ {
	case "integer":
		for _, v := range []string{"abc", "1.5", "1.0", "0", "-1", "1e1", "0x10", "%2B5", "%205", "05", "99999999999999999999", "NaN", "true"} {
			out = append(out, [2]string{name + " is " + v, kv(v)})
		}
		if m, ok := num("minimum"); ok {
			out = append(out, [2]string{name + " at minimum", kv(fmt.Sprint(m))}, [2]string{name + " below minimum", kv(fmt.Sprint(m - 1))})
		}
		if m, ok := num("maximum"); ok {
			out = append(out, [2]string{name + " at maximum", kv(fmt.Sprint(m))}, [2]string{name + " above maximum", kv(fmt.Sprint(m + 1))})
		}
	case "boolean":
		for _, v := range []string{"true", "false", "1", "0", "TRUE", "yes", "t"} {
			out = append(out, [2]string{name + " is " + v, kv(v)})
		}
	case "string":
		f, _ := prop["format"].(string)
		for _, b := range badFormats[f] {
			out = append(out, [2]string{name + ": " + b[0], kv(escape(b[1]))})
		}
		if m, ok := num("maxLength"); ok && m < 10000 {
			out = append(out, [2]string{name + " above maxLength", kv(strings.Repeat("a", int(m)+1))})
		}
		if f == "" {
			out = append(out, [2]string{name + " is odd text", kv("%F0%9F%A6%8B%20%22x%22")}, [2]string{name + " is invalid utf-8", kv("%FF%FE")})
		}
	}
	return out
}

type bodyMutant struct {
	desc string
	v    any
}

// omit as a value removes the property.
type omit struct{}

// bodyMutants returns variations of one property of a JSON body.
func bodyMutants(name string, present bool, prop map[string]any) []bodyMutant {
	out := []bodyMutant{{name + " null", nil}}
	if present {
		out = append(out, bodyMutant{"missing " + name, omit{}})
	}
	add := func(desc string, v any) { out = append(out, bodyMutant{name + desc, v}) }
	switch prop["type"] {
	case "string":
		add(" is a number", 7)
		add(" is an object", map[string]any{})
		add(" empty", "")
		f, _ := prop["format"].(string)
		for _, b := range badFormats[f] {
			add(": "+b[0], b[1])
		}
		if n, ok := prop["maxLength"].(float64); ok && n < 10000 {
			add(" above maxLength", strings.Repeat("a", int(n)+1))
		}
	case "integer":
		add(" is a string", "5")
		add(" is a float", json.Number("1.5"))
		add(" is 1.0", json.Number("1.0"))
		add(" zero", 0)
		add(" negative", -1)
	case "boolean":
		add(" is a string", "true")
		add(" is a number", 1)
	case "array":
		add(" is an object", map[string]any{})
		add(" is a string", "x")
		add(" empty", []any{})
		add(" holds null", []any{nil})
	default:
		add(" is a string", "x")
		add(" is an array", []any{})
		add(" is an empty object", map[string]any{})
	}
	return out
}

// escape percent-encodes for a query, leaving ${variables} intact.
func escape(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:${}", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
