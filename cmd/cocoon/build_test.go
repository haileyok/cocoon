package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Every build that people run has SQLite use fdatasync. See db.Fdatasync.
func TestBuildsUseFdatasync(t *testing.T) {
	build := regexp.MustCompile(`(?m)^.*go build .*\./cmd/cocoon.*$`)
	for _, file := range []string{"Dockerfile", "Dockerfile.alpine", "Makefile", "perf/run-cocoon.sh", "conformance/pair.sh"} {
		b, err := os.ReadFile("../../" + file)
		if err != nil {
			t.Fatal(err)
		}
		lines := build.FindAllString(string(b), -1)
		if len(lines) == 0 {
			t.Errorf("%s builds no cocoon", file)
		}
		// Without -O2, which is Go's default, SQLite would be several times as slow.
		everywhere := regexp.MustCompile(`(?m)^(ENV|export) CGO_CFLAGS ?= ?"?-g -O2 -DHAVE_FDATASYNC=1`).Match(b)
		for _, line := range lines {
			if !everywhere && !strings.Contains(line, `CGO_CFLAGS="-g -O2 -DHAVE_FDATASYNC=1"`) {
				t.Errorf("%s builds without it: %s", file, line)
			}
		}
	}
}
