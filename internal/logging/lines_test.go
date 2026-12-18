package logging

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// slowWriter keeps what is written. With gate, each write waits for one from it.
type slowWriter struct {
	gate chan struct{}

	mu     sync.Mutex
	got    bytes.Buffer
	writes int
}

func (w *slowWriter) Write(b []byte) (int, error) {
	if w.gate != nil {
		<-w.gate
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.writes++
	return w.got.Write(b)
}

func (w *slowWriter) lines() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return strings.SplitAfter(w.got.String(), "\n")
}

func within(t *testing.T, what string, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s: nothing happened", what)
	}
}

func inBackground(f func()) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		f()
	}()
	return done
}

func stillWaits(t *testing.T, what string, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
		t.Errorf("%s didn't wait", what)
	case <-time.After(50 * time.Millisecond):
	}
}

// underWay returns when the goroutine has taken the line that was just logged.
func underWay(l *Lines) {
	for {
		l.mu.Lock()
		writing := l.writing && len(l.waiting) == 0
		l.mu.Unlock()
		if writing {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

// TestLinesKeepOrder: with many who log, every line comes once and in one piece, and
// those of one goroutine in their order, also while the way of writing changes.
func TestLinesKeepOrder(t *testing.T) {
	const loggers, each = 16, 3000
	w := &slowWriter{}
	l := newLines(w)
	l.Buffer()
	var wg sync.WaitGroup
	for i := range loggers {
		wg.Go(func() {
			line := make([]byte, 0, 1000)
			for n := range each {
				line = fmt.Appendf(line[:0], "%d %d %s\n", i, n, strings.Repeat("x", n*7%900))
				if size, err := l.Write(line); err != nil || size != len(line) {
					t.Errorf("wrote %d of %d bytes, %v", size, len(line), err)
				}
				clear(line) // it was only lent
			}
		})
	}
	done := inBackground(wg.Wait)
	for changing := true; changing; {
		select {
		case <-done:
			changing = false
		case <-time.After(time.Millisecond):
			l.Unbuffer()
			l.Buffer()
		}
	}
	l.Unbuffer()
	next := make([]int, loggers)
	got := w.lines()
	for _, line := range got[:len(got)-1] {
		var i, n int
		var x string
		if _, err := fmt.Sscanf(line+"-", "%d %d %s", &i, &n, &x); err != nil && n*7%900 > 0 || n != next[i] || len(strings.TrimRight(x, "-")) != n*7%900 {
			t.Fatalf("logger %d is at line %d, and got %.40q: %v", i, next[i], line, err)
		}
		next[i]++
	}
	for i, n := range next {
		if n != each {
			t.Errorf("%d of %d lines of logger %d", n, each, i)
		}
	}
	if w.writes >= loggers*each {
		t.Errorf("%d writes for %d lines", w.writes, loggers*each)
	}
}

// TestLinesHang: while a write hangs, others log until the buffer is full, and wait then.
// Afterwards all lines are there.
func TestLinesHang(t *testing.T) {
	w := &slowWriter{gate: make(chan struct{})}
	l := newLines(w)
	l.Buffer()
	line := []byte(strings.Repeat("y", 1023) + "\n")
	logged := 0
	add := func(b []byte) {
		if _, err := l.Write(b); err != nil {
			t.Error(err)
		}
	}
	within(t, "logging while a write hangs", inBackground(func() {
		add([]byte("first\n"))
		underWay(l)
		for ; logged < maxWaiting/len(line)-1; logged++ {
			add(line)
		}
	}))
	tooMany := []byte(strings.Repeat("x", 1023) + "\n")
	waits := inBackground(func() { add(tooMany) })
	stillWaits(t, "who logs into a full buffer", waits)
	w.gate <- struct{}{} // the first
	within(t, "logging after the write has ended", waits)
	written := inBackground(l.Wait)
	stillWaits(t, "Wait", written)
	close(w.gate)
	within(t, "Wait", written)
	if got := w.lines(); len(got) != logged+3 || got[0] != "first\n" || got[1] != string(line) || got[len(got)-2] != string(tooMany) {
		t.Errorf("%d lines, from %.10q to %.10q", len(got)-1, got[0], got[len(got)-2])
	}

	large := []byte(strings.Repeat("z", 3*maxWaiting) + "\n")
	within(t, "a line larger than the buffer", inBackground(func() {
		add(large)
		add(line)
		l.Wait()
	}))
	if got := w.lines(); got[len(got)-3] != string(large) || got[len(got)-2] != string(line) {
		t.Error("the large line isn't there as it was, or the next one isn't")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if cap(l.waiting) > keepWaiting || cap(l.spare) > keepWaiting {
		t.Errorf("buffers of %d and %d bytes stay", cap(l.waiting), cap(l.spare))
	}
}

// TestUnbufferWaits: it waits also for a write that is under way, and so does whoever
// logs then.
func TestUnbufferWaits(t *testing.T) {
	w := &slowWriter{gate: make(chan struct{})}
	l := newLines(w)
	l.Buffer()
	_, _ = l.Write([]byte("first\n"))
	underWay(l)
	ended := inBackground(l.Unbuffer)
	stillWaits(t, "Unbuffer", ended)
	second := inBackground(func() { _, _ = l.Write([]byte("second\n")) })
	stillWaits(t, "who logs after Unbuffer", second)
	close(w.gate)
	within(t, "Unbuffer", ended)
	within(t, "logging after Unbuffer", second)
	if got := strings.Join(w.lines(), ""); got != "first\nsecond\n" {
		t.Errorf("the lines are %q", got)
	}
}

// TestLinesOnIdleServer: a line needs no other line and no timer to be written.
func TestLinesOnIdleServer(t *testing.T) {
	r, w := io.Pipe()
	l := newLines(w)
	l.Buffer()
	in := bufio.NewScanner(r)
	for i := range 100 {
		want := fmt.Sprint("line ", i)
		if _, err := l.Write([]byte(want + "\n")); err != nil {
			t.Fatal(err)
		}
		within(t, want, inBackground(func() {
			if !in.Scan() || in.Text() != want {
				t.Errorf("got %q, want %q", in.Text(), want)
			}
		}))
	}
}

// TestLinesTogether: on one core, the lines of all who can run then come in one write.
func TestLinesTogether(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	w := &slowWriter{}
	l := newLines(w)
	l.Buffer()
	const loggers, rounds = 32, 50
	for range rounds {
		start := make(chan struct{})
		var wg sync.WaitGroup
		for range loggers {
			wg.Go(func() {
				<-start
				_, _ = l.Write([]byte("line\n"))
			})
		}
		runtime.Gosched()
		close(start)
		wg.Wait()
		l.Wait()
	}
	if got := len(w.lines()) - 1; got != loggers*rounds || w.writes > got/8 {
		t.Errorf("%d writes for %d lines", w.writes, got)
	}
}

// TestErrorsWait: whoever logs an error goes on when it's written, and others at once.
func TestErrorsWait(t *testing.T) {
	w := &slowWriter{gate: make(chan struct{})}
	logger := New(w, slog.LevelInfo)
	LinesOf(logger).Buffer()
	for name, l := range map[string]*slog.Logger{"plain": logger, "with": logger.With("a", 1).With("b", 2), "group": logger.WithGroup("g").With("c", 3)} {
		within(t, name+", a warning", inBackground(func() { l.Warn("warning") }))
		failed := inBackground(func() { l.Error("error") })
		stillWaits(t, name+", an error", failed)
		go func() {
			for range 2 { // the warning may have been under way
				select {
				case w.gate <- struct{}{}:
				case <-failed:
				}
			}
		}()
		within(t, name+", an error", failed)
		if got := w.lines(); !strings.Contains(got[len(got)-2], `"level":"ERROR"`) {
			t.Errorf("%s: the last line is %q", name, got[len(got)-2])
		}
	}
	if LinesOf(logger.With("a", 1)) != nil || LinesOf(logger.WithGroup("a")) != nil || LinesOf(slog.New(slog.DiscardHandler)) != nil {
		t.Error("a logger that adds something gives its lines away")
	}
}

// TestLinesOfProcess is the process of TestEndOfProcess.
func TestLinesOfProcess(t *testing.T) {
	mode := os.Getenv("COCOON_TEST_LOG")
	if mode == "" {
		return
	}
	logger := New(os.Stdout, slog.LevelInfo)
	lines := LinesOf(logger)
	lines.Buffer()
	func() {
		defer lines.Unbuffer()
		if mode == "kill" {
			told := os.NewFile(3, "told")
			for i := 0; ; i++ {
				logger.Info("line", "i", i)
				if _, err := told.Write([]byte("x")); err != nil {
					os.Exit(3)
				}
			}
		}
		for i := range 5000 {
			logger.Info("line", "i", i)
		}
		if mode == "panic" {
			panic("on purpose")
		}
	}()
	logger.Info("after the end") // by whoever still runs
	os.Exit(1)
}

// TestEndOfProcess: what a process logs isn't lost when it ends, be it with os.Exit or by
// a panic in the function that started the buffer. A kill can cost what wasn't written.
func TestEndOfProcess(t *testing.T) {
	for _, mode := range []string{"exit", "panic", "kill"} {
		out, err := os.Create(filepath.Join(t.TempDir(), "out"))
		if err != nil {
			t.Fatal(err)
		}
		defer out.Close()
		told, tell, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestLinesOfProcess$")
		cmd.Env = append(os.Environ(), "COCOON_TEST_LOG="+mode)
		cmd.Stdout, cmd.ExtraFiles = out, []*os.File{tell}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		tell.Close()
		if mode == "kill" {
			if _, err := io.CopyN(io.Discard, told, 20000); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
		}
		rest, _ := io.Copy(io.Discard, told)
		told.Close()
		if err := cmd.Wait(); err == nil {
			t.Errorf("%s: no error", mode)
		}
		b, err := os.ReadFile(out.Name())
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		var last string
		for line := range strings.Lines(string(b)) {
			if last = line; strings.HasSuffix(line, fmt.Sprintf("\"i\":%d}\n", n)) {
				n++
			}
		}
		switch mode {
		case "exit":
			if n != 5000 || !strings.Contains(last, "after the end") {
				t.Errorf("%d of 5000 lines, the last one is %q", n, last)
			}
		case "panic":
			if n != 5000 || !strings.Contains(stderr.String(), "on purpose") {
				t.Errorf("%d of 5000 lines before a panic, which said %.200s", n, &stderr)
			}
		case "kill":
			logged := 20000 + int(rest)
			t.Logf("a kill has cost %d of %d lines", max(logged-n, 0), logged)
			if (logged-n)*len(last) > maxWaiting+len(last) {
				t.Errorf("%d of %d lines", n, logged)
			}
		}
	}
}
