package yield

import (
	"net"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"
)

// A request that arrives while all processors are taken by long work is answered soon. The
// client is another process, or it would wait for a processor itself. With runtime.Gosched
// alone an answer takes 8 ms, and without any yield over 100.
func TestRequestsAreAnsweredBesideLongWork(t *testing.T) {
	if addr := os.Getenv("YIELD_TEST_ADDR"); addr != "" {
		ask(t, addr)
		return
	}
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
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
					w.Often()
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
		t.Errorf("%v\n%s", err, out)
	}
	if working.Load() != 0 {
		t.Errorf("%d still work", working.Load())
	}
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
	if p50 := took[len(took)/2]; p50 > 4*time.Millisecond {
		t.Errorf("half of the answers took longer than %s", p50)
	}
}

// Work that leaves half of the processors to others doesn't stop.
func TestFewDontYield(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
	yields := func(n int) bool {
		all := make([]Work, n)
		for i := range all {
			all[i] = Begin()
			defer all[i].End()
		}
		for bells.Get() != nil {
		}
		time.Sleep(2 * Interval)
		all[0].Often()
		b := bells.Get()
		if b != nil {
			bells.Put(b)
		}
		return b != nil
	}
	if yields(2) {
		t.Error("two of four yielded")
	}
	for range 20 { // a pool may forget what it gets
		if yields(3) {
			return
		}
	}
	t.Error("three of four didn't yield")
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
