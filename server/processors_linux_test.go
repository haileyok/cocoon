package server

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Another process, because Go counts the processors when it starts.
func TestTwoProcessorsOnOneCore(t *testing.T) {
	want := func(t *testing.T, what string, n int) {
		t.Helper()
		if got := runtime.GOMAXPROCS(0); got != n {
			t.Errorf("%s: %d processors, want %d", what, got, n)
		}
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	switch os.Getenv("PROCESSORS_TEST") {
	case "default":
		var all, one unix.CPUSet
		want(t, "at the start", 1)
		var p processors
		p.adjust()
		want(t, "on one core", 2)
		p.adjust()
		want(t, "a minute later", 2)

		// The machine gets more, as a virtual one can.
		if err := unix.SchedGetaffinity(0, &one); err != nil {
			t.Fatal(err)
		}
		for i := range 3 {
			all.Set(i)
		}
		if err := unix.SchedSetaffinity(0, &all); err != nil {
			t.Skip(err)
		}
		p.adjust()
		want(t, "on three cores", 3)
		if err := unix.SchedSetaffinity(0, &one); err != nil {
			t.Fatal(err)
		}
		runtime.SetDefaultGOMAXPROCS() // as Go does by itself, once a second at most
		p.adjust()
		want(t, "back on one core", 2)
		return
	case "set":
		var p processors
		p.adjust()
		want(t, "with GOMAXPROCS=1", 1)
		return
	}

	var before, one unix.CPUSet
	if err := unix.SchedGetaffinity(0, &before); err != nil {
		t.Fatal(err)
	}
	for i := range len(before) * 64 {
		if before.IsSet(i) {
			one.Set(i)
			break
		}
	}
	if err := unix.SchedSetaffinity(0, &one); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := unix.SchedSetaffinity(0, &before); err != nil {
			t.Error(err)
		}
	}()
	for _, env := range [][]string{{"PROCESSORS_TEST=default"}, {"PROCESSORS_TEST=set", "GOMAXPROCS=1"}} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestTwoProcessorsOnOneCore$", "-test.v")
		for _, v := range os.Environ() {
			if !strings.HasPrefix(v, "GOMAXPROCS=") {
				cmd.Env = append(cmd.Env, v)
			}
		}
		cmd.Env = append(cmd.Env, env...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%v: %v\n%s", env, err, out)
		}
	}
}
