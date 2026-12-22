package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/urfave/cli/v2"
)

// The compose files always set COCOON_SESSION_HS256, and an empty value would mean false,
// whatever the flag's default is. So they say the default too.
func TestComposeFilesHaveTheDefaultOfSessionHS256(t *testing.T) {
	var value *bool
	for _, f := range newApp().Flags {
		if f, ok := f.(*cli.BoolFlag); ok && f.Name == "session-hs256" {
			value = &f.Value
		}
	}
	if value == nil {
		t.Fatal("no such flag")
	}
	want := fmt.Sprintf("COCOON_SESSION_HS256: ${COCOON_SESSION_HS256:-%t}\n", *value)
	for _, file := range []string{"docker-compose.yaml", "docker-compose.postgres.yaml", "docker-compose.noproxy.yaml"} {
		b, err := os.ReadFile("../../" + file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), want) {
			t.Errorf("%s doesn't have %s", file, want)
		}
	}
}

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
