package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// A tree is what encoding/json makes of a document (with UseNumber):
// map[string]any, []any, string, json.Number, bool or nil. nil is JSON null;
// an absent key is simply absent, so the two stay distinguishable.

const absent = "(absent)"

// Delta is one place where two trees differ. A and B are rendered values.
type Delta struct {
	Path string `json:"path"`
	A    string `json:"a"`
	B    string `json:"b"`
}

func diffTrees(a, b any) []Delta {
	var out []Delta
	walk("", a, b, &out)
	return out
}

func walk(path string, a, b any, out *[]Delta) {
	add := func(p, x, y string) { *out = append(*out, Delta{strings.TrimPrefix(p, "."), x, y}) }
	switch av := a.(type) {
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok {
			break
		}
		for _, k := range sortedKeys(av) {
			if y, ok := bv[k]; ok {
				walk(path+"."+k, av[k], y, out)
			} else {
				add(path+"."+k, render(av[k]), absent)
			}
		}
		for _, k := range sortedKeys(bv) {
			if _, ok := av[k]; !ok {
				add(path+"."+k, absent, render(bv[k]))
			}
		}
		return
	case []any:
		bv, ok := b.([]any)
		if !ok {
			break
		}
		for i := range max(len(av), len(bv)) {
			p := fmt.Sprintf("%s[%d]", path, i)
			switch {
			case i >= len(bv):
				add(p, render(av[i]), absent)
			case i >= len(av):
				add(p, absent, render(bv[i]))
			default:
				walk(p, av[i], bv[i], out)
			}
		}
		return
	}
	if x, y := render(a), render(b); x != y {
		add(path, x, y)
	}
}

// render is unambiguous about types: a string is quoted, a number is not.
func render(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%#v", v)
	}
	s := string(b)
	for _, r := range [][2]string{{`\u003c`, "<"}, {`\u003e`, ">"}, {`\u0026`, "&"}} {
		s = strings.ReplaceAll(s, r[0], r[1])
	}
	return s
}

func sortedKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}
