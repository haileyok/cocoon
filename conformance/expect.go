package main

import (
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
)

// Comparing two refusals proves little when the scenario meant both servers
// to succeed. reference-status.txt therefore records what the reference
// answers to each step of the hand-written scenarios. It was read through
// when written. A step that answers something else is a harness error: the
// scenario no longer reaches what it was written to compare.

type expectations map[string]int

func loadExpectations(path string) (expectations, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := expectations{}
	for i, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		st, name, ok := strings.Cut(l, " ")
		n, err := strconv.Atoi(st)
		if !ok || err != nil {
			return nil, fmt.Errorf("%s:%d: want \"status step\"", path, i+1)
		}
		out[name] = n
	}
	return out, nil
}

// generated reports whether a scenario comes from the endpoint table, where
// only the valid request has an expected status.
func generated(scenario string) bool {
	for _, p := range []string{"params/", "auth/", "transport/", "status/"} {
		if strings.HasPrefix(scenario, p) {
			return true
		}
	}
	return false
}

// refStatus is what the reference answered, when one side is the reference.
func refStatus(s stepStat, kinds [2]string) (int, bool) {
	switch {
	case generated(s.Scenario) || s.StatusA == 0 || s.Endpoint == hoseNSID && s.StatusA < 100:
		return 0, false
	case kinds[0] == "ref":
		return s.StatusA, true
	case kinds[1] == "ref":
		return s.StatusB, true
	}
	return 0, false
}

// check compares the steps that ran with what was expected, and with full
// set also the other way around. Scenarios with skipped steps are left out:
// those are reported already, and what follows a skipped step may well differ.
func (e expectations) check(steps []stepStat, skipped map[string]bool, kinds [2]string, full bool) (broken []string) {
	seen := map[string]bool{}
	for _, s := range steps {
		got, ok := refStatus(s, kinds)
		if !ok || skipped[s.Scenario] {
			continue
		}
		name := s.Scenario + " / " + s.Step
		seen[name] = true
		if want, ok := e[name]; !ok {
			broken = append(broken, name+": not in reference-status.txt; check that it does what it says, then run with -update")
		} else if want != got {
			broken = append(broken, fmt.Sprintf("%s: the reference answered %d, and reference-status.txt says %d", name, got, want))
		}
	}
	if full && len(seen) > 0 {
		for _, name := range sortedKeys(e) {
			if scenario, _, _ := strings.Cut(name, " / "); !seen[name] && !skipped[scenario] {
				broken = append(broken, name+": in reference-status.txt, but didn't run")
			}
		}
	}
	return broken
}

func writeExpectations(path string, steps []stepStat, kinds [2]string) error {
	var lines []string
	for _, s := range steps {
		if st, ok := refStatus(s, kinds); ok {
			lines = append(lines, fmt.Sprintf("%d %s / %s", st, s.Scenario, s.Step))
		}
	}
	slices.SortStableFunc(lines, func(a, b string) int { return strings.Compare(a[4:], b[4:]) })
	return os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644)
}
