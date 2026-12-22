package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/haileyok/cocoon/conformance/internal/wire"
)

func parse(t *testing.T, s string) any {
	t.Helper()
	v, err := parseJSON([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// Differences a client can see must survive the comparison, above all those
// between an absent field, null and an empty value.
func TestDiffSeesEveryKindOfDifference(t *testing.T) {
	for _, c := range []struct{ a, b, path string }{
		{`{"x":null}`, `{}`, "x"},
		{`{"x":""}`, `{}`, "x"},
		{`{"x":[]}`, `{}`, "x"},
		{`{"x":null}`, `{"x":""}`, "x"},
		{`{"x":[]}`, `{"x":null}`, "x"},
		{`{"x":[]}`, `{"x":{}}`, "x"},
		{`{"x":1}`, `{"x":"1"}`, "x"},
		{`{"x":1}`, `{"x":1.0}`, "x"},
		{`{"x":false}`, `{"x":0}`, "x"},
		{`{"x":[1,2]}`, `{"x":[2,1]}`, "x[0]"},
		{`{"x":[1]}`, `{"x":[1,null]}`, "x[1]"},
		{`{"x":{"y":[{"z":1}]}}`, `{"x":{"y":[{"z":2}]}}`, "x.y[0].z"},
		{`[]`, `{}`, ""},
		{`{"x":9007199254740993}`, `{"x":9007199254740992}`, "x"},
	} {
		ds := diffTrees(parse(t, c.a), parse(t, c.b))
		if len(ds) == 0 || ds[0].Path != c.path {
			t.Errorf("%s vs %s: got %v, want a difference at %q", c.a, c.b, ds, c.path)
		}
		if ds := diffTrees(parse(t, c.a), parse(t, c.a)); len(ds) != 0 {
			t.Errorf("%s differs from itself: %v", c.a, ds)
		}
	}
}

func norm(host string) *normalizer {
	return newNormalizer(host, map[string]bool{}, func(string, string) (string, bool) { return "", false })
}

func TestNormalizingKeepsFormats(t *testing.T) {
	now := time.Now().UTC()
	n := norm("a.zz")
	n.bind("did:plc:aaaaaaaaaaaaaaaaaaaaaaaa", "<did:alice>")
	for _, c := range []struct{ name, in, want string }{
		{"milliseconds", now.Format("2006-01-02T15:04:05.000Z"), "<now ms Z>"},
		{"seconds", now.Format("2006-01-02T15:04:05Z"), "<now s Z>"},
		{"microseconds", now.Format("2006-01-02T15:04:05.000000Z"), "<now not-ms Z>"},
		{"offset", now.Format("2006-01-02T15:04:05.000") + "+00:00", "<now ms +00:00>"},
		{"SQL", now.Format("2006-01-02 15:04:05.000000000") + "+00:00", "<now with a space, not-ms +00:00>"},
		{"a uuid", "de883894-c667-4c08-a61f-2e60efa31f61", "<uuid>"},
		{"a uuid that rises", "01a28a4a-2115-7672-9431-ab33052aceda", "<uuid>"},
		{"an old time", "2026-01-01T00:00:00.000Z", "2026-01-01T00:00:00.000Z"},
		{"an old tid", "3kaaaaaaaaa2b", "3kaaaaaaaaa2b"},
		{"a known did", "at://did:plc:aaaaaaaaaaaaaaaaaaaaaaaa/x", "at://<did:alice>/x"},
		{"the host", "https://a.zz/x", "https://<HOST>/x"},
		{"another host ending the same", "data.zz", "data.zz"},
		{"a did:web", "did:web:a.zz", "did:web:<HOST>"},
	} {
		if got := n.value("s", "", c.in); got != c.want {
			t.Errorf("%s: %q became %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

// The same value must get the same label and different values different ones,
// or a wrong cross-reference would go unnoticed.
func TestLabelsKeepReferencesApart(t *testing.T) {
	const x, y = "did:plc:bbbbbbbbbbbbbbbbbbbbbbbb", "did:plc:cccccccccccccccccccccccc"
	right := norm("a.zz").value("s", "", map[string]any{"a": x, "b": x})
	wrong := norm("b.zz").value("s", "", map[string]any{"a": x, "b": y})
	if len(diffTrees(right, wrong)) == 0 {
		t.Error("a reference to another account looks like a reference to the same one")
	}
}

func TestTokensAreComparedInside(t *testing.T) {
	k, now := wire.NewKey(), time.Now().Unix()
	mk := "did:key:" + k.Multikey()
	n := newNormalizer("a.zz", map[string]bool{}, func(string, string) (string, bool) { return mk, true })
	claims := func(change func(map[string]any)) map[string]any {
		c := map[string]any{"iss": "did:web:x", "aud": "did:web:y", "iat": now, "exp": now + 60, "lxm": "a.b.c", "jti": "1"}
		change(c)
		return c
	}
	base := n.value("s", "", k.SignJWT(map[string]any{"typ": "JWT"}, claims(func(map[string]any) {})))
	if got := render(base); !strings.Contains(got, `"sig":"valid"`) {
		t.Fatalf("a good signature isn't recognised: %s", got)
	}
	for name, tok := range map[string]string{
		"audience":     k.SignJWT(map[string]any{"typ": "JWT"}, claims(func(c map[string]any) { c["aud"] = "did:web:z" })),
		"lifetime":     k.SignJWT(map[string]any{"typ": "JWT"}, claims(func(c map[string]any) { c["exp"] = now + 61 })),
		"no expiry":    k.SignJWT(map[string]any{"typ": "JWT"}, claims(func(c map[string]any) { delete(c, "exp") })),
		"extra header": k.SignJWT(map[string]any{"typ": "JWT", "crv": "x"}, claims(func(map[string]any) {})),
		"other signer": wire.NewKey().SignJWT(map[string]any{"typ": "JWT"}, claims(func(map[string]any) {})),
	} {
		if len(diffTrees(base, n.value("s", "", tok))) == 0 {
			t.Errorf("a token with a different %s compares equal", name)
		}
	}
	if d := diffTrees(base, n.value("s", "", k.SignJWT(map[string]any{"typ": "JWT"}, claims(func(c map[string]any) { c["jti"] = "2" })))); len(d) != 0 {
		t.Errorf("a different jti is reported: %v", d)
	}
}

func TestCBORReportsWhatIsNotCanonical(t *testing.T) {
	for name, b := range map[string][]byte{
		"long integer":  {0x18, 0x01},
		"unsorted keys": {0xa2, 0x61, 'b', 0x01, 0x61, 'a', 0x02},
		"repeated key":  {0xa2, 0x61, 'a', 0x01, 0x61, 'a', 0x02},
	} {
		if _, _, strict, err := decodeCBOR(b); err == nil && len(strict) == 0 {
			t.Errorf("%s: nothing reported", name)
		}
	}
	v := map[string]any{"b": []any{json.Number("1"), nil, true}, "aa": "x", "l": map[string]any{"$bytes": "AQI"}}
	b, err := encodeCBOR(v)
	if err != nil {
		t.Fatal(err)
	}
	got, n, strict, err := decodeCBOR(b)
	if err != nil || n != len(b) || len(strict) > 0 || render(got) != render(v) {
		t.Errorf("round trip: %s, %d of %d bytes, %v, %v", render(got), n, len(b), strict, err)
	}
}

func TestCARNoticesDamage(t *testing.T) {
	m := &mover{key: wire.NewKey(), did: "did:plc:aaaaaaaaaaaaaaaaaaaaaaaa"}
	good := m.repoCAR(map[string]any{bottomKey(post + "/x"): rec("hi")}, nil)
	ok := func(map[string]any, []byte) string { return "valid" }
	base := decodeCAR(good, false, ok)
	bad := append([]byte{}, good...)
	bad[len(bad)-1] ^= 1 // inside the commit's signature
	if len(diffTrees(base, decodeCAR(bad, false, ok))) == 0 {
		t.Error("a block that doesn't match its cid compares equal")
	}
	if len(diffTrees(base, decodeCAR(good[:len(good)-3], false, ok))) == 0 {
		t.Error("a truncated archive compares equal")
	}
}

func write1(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAllowedDifferences(t *testing.T) {
	for name, body := range map[string]string{
		"no reason":    "- {id: x, path: a}",
		"no path":      "- {id: x, reason: r}",
		"repeated id":  "- {id: x, reason: r, path: a}\n- {id: x, reason: r, path: b}",
		"bad pattern":  "- {id: x, reason: r, path: '('}",
		"not a list":   "id: x",
		"no id at all": "- {reason: r, path: a}",
	} {
		if _, err := loadAllowed(write1(t, "allow.yaml", body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	list, err := loadAllowed(write1(t, "allow.yaml", "- {id: x, reason: r, path: 'headers\\.vary', b: '\"origin\"'}\n- {id: stale, reason: r, path: nothing}"))
	if err != nil {
		t.Fatal(err)
	}
	fs := []Finding{
		{Delta: Delta{"headers.vary", `"a"`, `"origin"`}},
		{Delta: Delta{"headers.vary", `"a"`, `"origin, x"`}}, // patterns match whole values
		{Delta: Delta{"headers.vary.x", `"a"`, `"origin"`}},
	}
	applyAllowed(list, fs)
	if fs[0].Allowed != "x" || fs[1].Allowed != "" || fs[2].Allowed != "" {
		t.Errorf("allowed: %q %q %q", fs[0].Allowed, fs[1].Allowed, fs[2].Allowed)
	}
	if list[0].hits != 1 || list[1].hits != 0 {
		t.Errorf("hits: %d %d", list[0].hits, list[1].hits)
	}
}

// A run that compared nothing, or not everything, must not look like a pass.
func TestExitCode(t *testing.T) {
	step := []stepStat{{Scenario: "s", Step: "x"}}
	for _, c := range []struct {
		name string
		rep  Report
		want int
	}{
		{"all equal", Report{Steps: step}, 0},
		{"nothing ran", Report{}, 2},
		{"a difference", Report{Steps: step, Findings: []Finding{{}}}, 1},
		{"an accepted difference", Report{Steps: step, Findings: []Finding{{Allowed: "x"}}}, 0},
		{"a skipped step", Report{Steps: step, Skipped: []string{"x"}}, 2},
		{"a harness error", Report{Steps: step, Broken: []string{"x"}}, 2},
		{"a stale entry", Report{Steps: step, Stale: []string{"x"}}, 2},
	} {
		if got := c.rep.exitCode(); got != c.want {
			t.Errorf("%s: exit code %d, want %d", c.name, got, c.want)
		}
	}
}

func TestExpectations(t *testing.T) {
	e, err := loadExpectations(write1(t, "ref.txt", "200 s / a\n400 s / b\n200 s / gone\n"))
	if err != nil {
		t.Fatal(err)
	}
	steps := []stepStat{
		{Scenario: "s", Step: "a", StatusA: 400, StatusB: 200}, // B is cocoon; only A counts
		{Scenario: "s", Step: "b", StatusA: 400, StatusB: 400},
		{Scenario: "s", Step: "new", StatusA: 200, StatusB: 200},
		{Scenario: "params/x", Step: "a", StatusA: 500, StatusB: 200},
	}
	got := strings.Join(e.check(steps, nil, [2]string{"ref", "cocoon"}, true), "\n")
	for _, want := range []string{"s / a: the reference answered 400", "s / new: not in", "s / gone: in reference-status.txt, but didn't run"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if b := e.check(steps, map[string]bool{"s": true}, [2]string{"ref", "cocoon"}, true); len(b) != 0 {
		t.Errorf("a scenario with skipped steps is judged: %v", b)
	}
	if n := strings.Count(got, "\n") + 1; n != 3 {
		t.Errorf("%d problems, want 3:\n%s", n, got)
	}
}

// One server may reveal a value earlier than the other. That isn't a
// difference, but mixing up two values is.
func TestLabelsPairUp(t *testing.T) {
	s := func(v string) any { return map[string]any{"x": "at://" + v + "/y"} }
	const a1, a2, b1, b2 = "<did first:p.did>", "<did first:q.did>", "<did first:r.did>", "<did first:s.did>"
	p := newPairs()
	for _, c := range []struct {
		a, b string
		same bool
	}{
		{a1, b1, true}, {a1, b1, true}, {a2, b1, false}, {a1, b2, false}, {a2, b2, true}, {a1, a1, false},
		{"<cid first:z>", "<did first:z>", false}, {"<tid first:same>", "<tid first:same>", true}, {"<tid first:same>", "<tid first:other>", false},
	} {
		if got := len(p.diff(s(c.a), s(c.b))) == 0; got != c.same {
			t.Errorf("%s vs %s: same is %v, want %v", c.a, c.b, got, c.same)
		}
	}
}

func TestAlign(t *testing.T) {
	for _, c := range []struct{ a, b, want string }{
		{"abc", "abc", "[[0 0] [1 1] [2 2]]"},
		{"xabc", "abc", "[[0 -1] [1 0] [2 1] [3 2]]"},
		{"abc", "abcx", "[[0 0] [1 1] [2 2] [-1 3]]"},
		{"axc", "ayc", "[[0 0] [1 1] [2 2]]"},
		{"", "ab", "[[-1 0] [-1 1]]"},
		{"axyc", "azc", "[[0 0] [1 1] [2 -1] [3 2]]"},
		{"", "", "[]"},
	} {
		if got := fmt.Sprint(align(strings.Split(c.a, ""), strings.Split(c.b, ""))); got != c.want {
			t.Errorf("%q and %q: %s, want %s", c.a, c.b, got, c.want)
		}
	}
}

func TestCocoonRoutes(t *testing.T) {
	src := `
	s.echo.GET("/robots.txt", s.handleRobots)
	s.echo.POST("/xrpc/com.atproto.server.one", s.handleOne)
	query("com.atproto.space.two", s.handleTwo)
	method("com.atproto.server.three", s.handleThree, session...)
	xrpc.HandleMethod(s.echo, &lexicon.Method{NSID: "app.bsky.four"}, s.handleFour)
	xrpc.CheckParams(lexicon.MethodFor("com.atproto.server.notARoute"))`
	got := cocoonRoutes(src)
	slices.Sort(got)
	want := []string{"/robots.txt", "/xrpc/app.bsky.four", "/xrpc/com.atproto.server.one", "/xrpc/com.atproto.server.three", "/xrpc/com.atproto.space.two"}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if len((&routes{}).missed()) != len(endpoints()) {
		t.Error("a scan that found nothing was believed")
	}
}

// Two records with the same content are one block. Its name must not depend on
// which of the nodes that link to it comes first.
func TestSharedBlockName(t *testing.T) {
	rec := map[string]any{"$type": "com.example.note"}
	raw, _ := cidOf(cborMust(rec))
	node := func(key string) any {
		return map[string]any{"l": nil, "e": []any{map[string]any{
			"p": json.Number("0"), "k": map[string]any{"$bytes": base64.RawStdEncoding.EncodeToString([]byte(key))},
			"t": nil, "v": map[string]any{"$link": cidString(raw)},
		}}}
	}
	for _, keys := range [][]string{{"c/a", "c/b"}, {"c/b", "c/a"}} {
		c := newCAR(raw)
		for _, k := range keys {
			c.block(node(k))
		}
		c.block(rec)
		blocks := decodeCAR(c.buf, false, nil).(map[string]any)["blocks"].(map[string]any)
		if blocks["record c/a"] == nil {
			t.Errorf("nodes in order %v: the record is named differently: %v", keys, slices.Sorted(maps.Keys(blocks)))
		}
	}
}
