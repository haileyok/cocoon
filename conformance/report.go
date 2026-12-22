package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
)

func runtimeStack(b []byte) int { return runtime.Stack(b, false) }

// Report is the result of a run, as report.json holds it.
type Report struct {
	Started      string     `json:"started"`
	Seconds      float64    `json:"seconds"`
	A            string     `json:"a"`
	B            string     `json:"b"`
	Scenarios    int        `json:"scenarios"`
	AllScenarios int        `json:"allScenarios"`
	Filter       string     `json:"filter,omitempty"`
	Findings     []Finding  `json:"findings"`
	Steps        []stepStat `json:"steps"`
	Skipped      []string   `json:"skipped"`
	Broken       []string   `json:"broken"`
	Stale        []string   `json:"stale"`
	Routes       *routes    `json:"routes,omitempty"`
}

var (
	listIndex  = regexp.MustCompile(`\[\d+\]`)
	frameIndex = regexp.MustCompile(`^#(\w+) \d+`)
)

// group is one difference, however many steps and endpoints show it.
type group struct {
	Delta
	Allowed   string
	endpoints map[string][]Finding
	n         int
}

func (rep *Report) groups() []*group {
	index := map[string]*group{}
	var out []*group
	for _, f := range rep.Findings {
		// One per list, not one per entry, and one per kind of firehose event.
		f.Path = listIndex.ReplaceAllString(f.Path, "[n]")
		f.Path = frameIndex.ReplaceAllString(f.Path, "#$1 n")
		k := f.Allowed + "\x00" + f.Path + "\x00" + f.A + "\x00" + f.B
		g := index[k]
		if g == nil {
			g = &group{Delta: f.Delta, Allowed: f.Allowed, endpoints: map[string][]Finding{}}
			index[k] = g
			out = append(out, g)
		}
		g.endpoints[f.Endpoint] = append(g.endpoints[f.Endpoint], f)
		g.n++
	}
	slices.SortStableFunc(out, func(a, b *group) int { return len(b.endpoints) - len(a.endpoints) })
	return out
}

func (rep *Report) unaccepted() int {
	n := 0
	for _, f := range rep.Findings {
		if f.Allowed == "" {
			n++
		}
	}
	return n
}

// exitCode: 0 identical but for accepted differences, 1 differences, 2 the
// run itself can't be trusted or was incomplete.
func (rep *Report) exitCode() int {
	switch {
	case len(rep.Broken) > 0 || len(rep.Stale) > 0 || len(rep.Steps) == 0:
		return 2
	case rep.unaccepted() > 0:
		return 1
	case len(rep.Skipped) > 0:
		return 2
	}
	return 0
}

func (rep *Report) write(dir, compare string) error {
	b, err := json.MarshalIndent(rep, "", " ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "report.json"), b, 0o644); err != nil {
		return err
	}
	f, err := os.Create(filepath.Join(dir, "report.txt"))
	if err != nil {
		return err
	}
	defer f.Close()
	rep.details(f)
	rep.summary(f)
	if compare != "" {
		if err := rep.compareWith(io.MultiWriter(f, os.Stdout), compare); err != nil {
			return err
		}
	}
	rep.summary(os.Stdout)
	fmt.Printf("details: %s\n", filepath.Join(dir, "report.txt"))
	return nil
}

// coverage counts an endpoint's steps by what A answered.
type coverage struct{ ok, client, other, differ int }

func (rep *Report) details(w io.Writer) {
	byEndpoint := map[string][]*group{}
	fmt.Fprintf(w, "A is %s, B is %s.\n\n== Differences on more than three endpoints\n", rep.A, rep.B)
	for _, g := range rep.groups() {
		if g.Allowed != "" {
			continue
		}
		if len(g.endpoints) > 3 {
			eps := sortedKeys(g.endpoints)
			fmt.Fprintf(w, "\n%s   [%d steps, %d endpoints]\n  A: %s\n  B: %s\n  on: %s\n", g.Path, g.n, len(eps), clip(g.A, 600), clip(g.B, 600), clip(strings.Join(eps, " "), 800))
			continue
		}
		for ep := range g.endpoints {
			byEndpoint[ep] = append(byEndpoint[ep], g)
		}
	}
	for _, ep := range sortedKeys(byEndpoint) {
		fmt.Fprintf(w, "\n== %s\n", ep)
		for _, g := range byEndpoint[ep] {
			fs := g.endpoints[ep]
			steps := []string{}
			for _, f := range fs {
				steps = append(steps, f.Scenario+"/"+f.Step)
			}
			fmt.Fprintf(w, "\n%s   [%d]\n  A: %s\n  B: %s\n  steps: %s\n  first: %s\n", g.Path, len(fs), clip(g.A, 1200), clip(g.B, 1200), clip(strings.Join(steps, "; "), 900), fs[0].Request)
		}
	}
	fmt.Fprintf(w, "\n== Accepted differences\n")
	for _, g := range rep.groups() {
		if g.Allowed != "" {
			fmt.Fprintf(w, "%s: %s  A: %s  B: %s  [%d steps]\n", g.Allowed, g.Path, clip(g.A, 120), clip(g.B, 120), g.n)
		}
	}
	fmt.Fprintf(w, "\n== Coverage: steps per endpoint, by what A answered\n")
	c := map[string]*coverage{}
	for _, s := range rep.Steps {
		e := c[s.Endpoint]
		if e == nil {
			e = &coverage{}
			c[s.Endpoint] = e
		}
		switch {
		case s.Endpoint == hoseNSID || s.StatusA/100 == 2:
			e.ok++
		case s.StatusA/100 == 4:
			e.client++
		default:
			e.other++
		}
		if s.Differs {
			e.differ++
		}
	}
	for _, ep := range sortedKeys(c) {
		e := c[ep]
		note := ""
		if e.ok == 0 && rep.Routes.has(ep) {
			note = "   NO SUCCESSFUL CALL COMPARED"
		}
		fmt.Fprintf(w, "%-58s 2xx %3d  4xx %3d  other %2d  differ %3d%s\n", ep, e.ok, e.client, e.other, e.differ, note)
	}
	if rep.Routes != nil {
		rep.Routes.print(w, c)
	}
	fmt.Fprintln(w)
}

func (rep *Report) summary(w io.Writer) {
	// The worst difference of each step: a status outranks a body, and a body
	// outranks headers.
	worst := map[string]int{}
	for _, f := range rep.Findings {
		if f.Allowed == "" {
			k := f.Scenario + "\x00" + f.Step
			switch {
			case f.Path == "status" || f.Path == "transportError":
				worst[k] = max(worst[k], 3)
			case strings.HasPrefix(f.Path, "headers."):
				worst[k] = max(worst[k], 1)
			default:
				worst[k] = max(worst[k], 2)
			}
		}
	}
	var kinds [4]int
	for _, k := range worst {
		kinds[k]++
	}
	distinct := 0
	for _, g := range rep.groups() {
		if g.Allowed == "" {
			distinct++
		}
	}
	fmt.Fprintf(w, "%s vs %s: %d of %d scenarios, %d steps compared in %.0fs\n", rep.A, rep.B, rep.Scenarios, rep.AllScenarios, len(rep.Steps), rep.Seconds)
	fmt.Fprintf(w, "  %d steps differ: %d in status, %d in body, %d in headers only\n", len(worst), kinds[3], kinds[2], kinds[1])
	fmt.Fprintf(w, "  %d distinct differences (%d in all); %d more accepted by allow.yaml\n", distinct, rep.unaccepted(), len(rep.Findings)-rep.unaccepted())
	printList := func(title string, l []string) {
		if len(l) == 0 {
			return
		}
		fmt.Fprintf(w, "  %d %s:\n", len(l), title)
		for i, s := range l {
			if i == 15 && w == io.Writer(os.Stdout) {
				fmt.Fprintf(w, "    ... and %d more in report.txt\n", len(l)-15)
				break
			}
			fmt.Fprintf(w, "    %s\n", s)
		}
	}
	printList("steps NOT COMPARED, because a step before them failed on one server", rep.Skipped)
	printList("HARNESS ERRORS (an expectation about the reference was wrong)", rep.Broken)
	printList("allow.yaml entries that match nothing; delete them", rep.Stale)
	if rep.Filter != "" {
		fmt.Fprintf(w, "  Filtered by -run %q: unused allow.yaml entries and route coverage were not checked.\n", rep.Filter)
	}
	fmt.Fprintf(w, "%s\n", map[int]string{0: "CONFORMANCE-PASS", 1: "CONFORMANCE-DIFFERENCES", 2: "CONFORMANCE-INCOMPLETE"}[rep.exitCode()])
}

// compareWith lists the differences that appeared or went away since an
// earlier run.
func (rep *Report) compareWith(w io.Writer, path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var old Report
	if err := json.Unmarshal(b, &old); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	keys := func(r *Report) map[string]Finding {
		m := map[string]Finding{}
		for _, f := range r.Findings {
			if f.Allowed == "" {
				m[strings.Join([]string{f.Scenario, f.Step, f.Path, f.A, f.B}, "\x00")] = f
			}
		}
		return m
	}
	now, then := keys(rep), keys(&old)
	list := func(title string, a, b map[string]Finding) {
		n := 0
		for _, k := range sortedKeys(a) {
			if _, ok := b[k]; !ok {
				n++
				f := a[k]
				fmt.Fprintf(w, "%s %s/%s %s\n    A: %s\n    B: %s\n", title, f.Scenario, f.Step, f.Path, clip(f.A, 300), clip(f.B, 300))
			}
		}
		fmt.Fprintf(w, "%d %s since %s\n", n, title, path)
	}
	list("GONE", then, now)
	list("NEW", now, then)
	return nil
}
