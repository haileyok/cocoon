//go:build unix

package yield

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A request that arrives while all processors are taken by long work is answered soon. The
// client is another process, or it would wait for a processor itself. How soon depends on
// what else the machine does, so this is compared to the same work with runtime.Gosched
// alone, which takes 8 ms where this takes 0.2, and the best of a few times counts. Without
// any yield an answer takes about 40 ms.
func TestRequestsAreAnsweredBesideLongWork(t *testing.T) {
	if addr := os.Getenv("YIELD_TEST_ADDR"); addr != "" {
		ask(t, addr)
		return
	}
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	ours, gosched := time.Hour, time.Hour
	for range 5 {
		ours = min(ours, answerBeside(t, (*Work).Often))
		gosched = min(gosched, answerBeside(t, func(w *Work) {
			if w.due() {
				runtime.Gosched()
				w.turn = time.Now()
			}
		}))
		if ours < gosched/2 {
			break
		}
	}
	if ours >= gosched/2 {
		t.Errorf("half of the answers took longer than %s, and %s with runtime.Gosched alone", ours, gosched)
	}
	if Working() != 0 {
		t.Errorf("%d still work", Working())
	}
}

// answerBeside returns what half of the answers to another process take at least, while two
// goroutines work and call often all the time.
func answerBeside(t *testing.T, often func(*Work)) time.Duration {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		for b := make([]byte, 1); ; {
			if _, err := c.Read(b); err != nil {
				return
			}
			if _, err := c.Write(b); err != nil {
				return
			}
		}
	}()
	stop := make(chan struct{})
	var work sync.WaitGroup
	for range 2 {
		work.Go(func() {
			w := Begin()
			defer w.End()
			for {
				select {
				case <-stop:
					return
				default:
					often(&w)
				}
			}
		})
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestRequestsAreAnsweredBesideLongWork$", "-test.v")
	cmd.Env = append(os.Environ(), "YIELD_TEST_ADDR="+l.Addr().String())
	out, err := cmd.CombinedOutput()
	close(stop)
	work.Wait()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	_, after, _ := strings.Cut(string(out), "half took ")
	line, _, _ := strings.Cut(after, "\n")
	took, err := time.ParseDuration(line)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return took
}

func ask(t *testing.T, addr string) {
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var took []time.Duration
	for b := make([]byte, 1); len(took) < 100; {
		time.Sleep(2 * time.Millisecond)
		start := time.Now()
		if _, err := c.Write(b); err != nil {
			t.Fatal(err)
		}
		if _, err := c.Read(b); err != nil {
			t.Fatal(err)
		}
		took = append(took, time.Since(start))
	}
	slices.Sort(took)
	fmt.Println("half took", took[len(took)/2])
}

func TestNow(t *testing.T) {
	var all sync.WaitGroup
	for range 20 {
		all.Go(func() {
			for range 200 {
				Now()
			}
		})
	}
	all.Wait()

	b := newBell()
	for i := range 3 {
		if !b.ring() {
			t.Fatalf("the bell can't be used %d times", i+1)
		}
	}
	b.w.Close()
	if b.ring() {
		t.Error("a bell without a pipe rang")
	}
	if (&bell{}).ring() {
		t.Error("no bell rang")
	}
	runtime.KeepAlive(b)
}
