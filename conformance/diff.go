package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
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

func diffTrees(a, b any) []Delta { return newPairs().diff(a, b) }

// pairs knows which label of one server stands for which label of the other.
// A label names the place where a value was first seen, and one server may
// show a value a step earlier than the other: the reference returns didDoc at
// signup, so its keys get their names there. Two labels not seen together with
// any other are taken for the same thing from then on. After that, a label
// next to a different partner is a difference.
type pairs struct{ ab, ba map[string]string }

func newPairs() *pairs { return &pairs{map[string]string{}, map[string]string{}} }

var reLabel = regexp.MustCompile(`<([a-z-]+) first:[^<>]*>`)

func (p *pairs) diff(a, b any) []Delta {
	var out []Delta
	p.walk("", a, b, &out)
	return out
}

// same compares two rendered values, and pairs the labels in them up.
func (p *pairs) same(x, y string) bool {
	if reLabel.ReplaceAllString(x, "<$1>") != reLabel.ReplaceAllString(y, "<$1>") {
		return false
	}
	la, lb := reLabel.FindAllString(x, -1), reLabel.FindAllString(y, -1)
	for i := range la {
		b, okA := p.ab[la[i]]
		a, okB := p.ba[lb[i]]
		if okA && b != lb[i] || okB && a != la[i] {
			return false
		}
	}
	for i := range la {
		p.ab[la[i]], p.ba[lb[i]] = lb[i], la[i]
	}
	return true
}

func (p *pairs) walk(path string, a, b any, out *[]Delta) {
	add := func(at, x, y string) { *out = append(*out, Delta{strings.TrimPrefix(at, "."), x, y}) }
	switch av := a.(type) {
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok {
			break
		}
		for _, k := range sortedKeys(av) {
			if y, ok := bv[k]; ok {
				p.walk(path+"."+k, av[k], y, out)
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
			at := fmt.Sprintf("%s[%d]", path, i)
			switch {
			case i >= len(bv):
				add(at, render(av[i]), absent)
			case i >= len(av):
				add(at, absent, render(bv[i]))
			default:
				p.walk(at, av[i], bv[i], out)
			}
		}
		return
	}
	if x, y := render(a), render(b); !p.same(x, y) {
		if x == y {
			y += " (but not the value paired with it before)"
		}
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
