package main

import (
	"fmt"
	"os"
	"regexp"

	"gopkg.in/yaml.v3"
)

// Allowed is one accepted difference from allow.yaml. Each field that is set
// is a regular expression that must match the whole value.
type Allowed struct {
	ID       string `yaml:"id"`
	Reason   string `yaml:"reason"`
	Endpoint string `yaml:"endpoint"`
	Scenario string `yaml:"scenario"`
	Step     string `yaml:"step"`
	Path     string `yaml:"path"`
	A        string `yaml:"a"`
	B        string `yaml:"b"`

	res  [6]*regexp.Regexp
	hits int
}

func loadAllowed(path string) ([]*Allowed, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var list []*Allowed
	if err := yaml.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	ids := map[string]bool{}
	for _, a := range list {
		if a.ID == "" || a.Reason == "" || a.Path == "" {
			return nil, fmt.Errorf("%s: entry %q needs an id, a reason and a path", path, a.ID)
		}
		if ids[a.ID] {
			return nil, fmt.Errorf("%s: id %q is used twice", path, a.ID)
		}
		ids[a.ID] = true
		for i, p := range []string{a.Endpoint, a.Scenario, a.Step, a.Path, a.A, a.B} {
			if p == "" {
				continue
			}
			if a.res[i], err = regexp.Compile(`(?s)^(?:` + p + `)$`); err != nil {
				return nil, fmt.Errorf("%s: %s: %w", path, a.ID, err)
			}
		}
	}
	return list, nil
}

func (a *Allowed) matches(f Finding) bool {
	for i, v := range []string{f.Endpoint, f.Scenario, f.Step, f.Path, f.A, f.B} {
		if a.res[i] != nil && !a.res[i].MatchString(v) {
			return false
		}
	}
	return true
}

// applyAllowed marks accepted findings. Every entry that matches a finding
// counts as used, so overlapping entries don't look stale.
func applyAllowed(list []*Allowed, fs []Finding) {
	for i := range fs {
		for _, a := range list {
			if a.matches(fs[i]) {
				a.hits++
				if fs[i].Allowed == "" {
					fs[i].Allowed = a.ID
				}
			}
		}
	}
}
