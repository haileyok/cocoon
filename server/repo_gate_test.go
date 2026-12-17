package server

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"testing/synctest"
)

// read calls readRepo with one that returns the values given, one after the
// other, after running what comes before each.
func gatedRead(ctx context.Context, s *Server, during ...func()) (reads int, err error) {
	_, err = readRepo(ctx, s, "did:plc:a", func() (none struct{}, err error) {
		if reads < len(during) {
			during[reads]()
		}
		reads++
		return none, nil
	})
	return reads, err
}

// TestReadRepo: a read counts only if no import was running at any time during
// it.
func TestReadRepo(t *testing.T) {
	const did = "did:plc:a"
	shut := func(s *Server) func() { return func() { s.repoGates.shut(did) } }
	open := func(s *Server) func() { return func() { s.repoGates.settle(did, nil) } }
	both := func(fns ...func()) func() {
		return func() {
			for _, fn := range fns {
				fn()
			}
		}
	}
	nothing := func() {}

	t.Run("open", func(t *testing.T) {
		s := &Server{}
		if n, err := gatedRead(t.Context(), s); n != 1 || err != nil {
			t.Errorf("read %d times, %v", n, err)
		}
	})
	t.Run("an import of another repo", func(t *testing.T) {
		s := &Server{}
		s.repoGates.shut("did:plc:b")
		if n, err := gatedRead(t.Context(), s); n != 1 || err != nil {
			t.Errorf("read %d times, %v", n, err)
		}
	})
	t.Run("an import began and ended", func(t *testing.T) {
		s := &Server{}
		if n, err := gatedRead(t.Context(), s, both(shut(s), open(s)), nothing, nothing); n != 2 || err != nil {
			t.Errorf("read %d times, %v", n, err)
		}
	})
	t.Run("an import was left halfway and undone", func(t *testing.T) {
		s := &Server{}
		fail := func() { s.repoGates.settle(did, errRepoUnsettled) }
		if n, err := gatedRead(t.Context(), s, both(shut(s), fail, shut(s), open(s)), nothing); n != 2 || err != nil {
			t.Errorf("read %d times, %v", n, err)
		}
		// Without shut, as when its note can't be read.
		if n, err := gatedRead(t.Context(), s, both(fail, open(s)), nothing); n != 2 || err != nil {
			t.Errorf("read %d times, %v", n, err)
		}
	})
	t.Run("an import is running", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := &Server{}
			s.repoGates.shut(did)
			n, done := 0, false
			go func() {
				n, _ = gatedRead(context.Background(), s)
				done = true
			}()
			synctest.Wait()
			if n != 0 || done {
				t.Fatal("read during the import")
			}
			s.repoGates.settle(did, nil)
			synctest.Wait()
			if n != 1 || !done {
				t.Errorf("read %d times after it", n)
			}
		})
	})
	t.Run("an import was left halfway", func(t *testing.T) {
		s := &Server{}
		s.repoGates.shut(did)
		s.repoGates.settle(did, errRepoUnsettled)
		if n, err := gatedRead(t.Context(), s); n != 0 || !errors.Is(err, errRepoUnsettled) {
			t.Errorf("read %d times, %v", n, err)
		}
		if got := fmt.Sprint(s.repoGates.allBroken()); got != "["+did+"]" {
			t.Errorf("to be settled: %s", got)
		}
	})
	t.Run("the client left", func(t *testing.T) {
		s := &Server{}
		s.repoGates.shut(did)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if n, err := gatedRead(ctx, s); n != 0 || !errors.Is(err, context.Canceled) {
			t.Errorf("read %d times, %v", n, err)
		}
	})
	t.Run("nothing is kept", func(t *testing.T) {
		s := &Server{}
		var wg sync.WaitGroup
		for i := range 200 {
			wg.Go(func() {
				switch i % 20 {
				case 0: // as the holder of the write lock does
					s.repoGates.shut("did:plc:c")
				default:
					_, _ = gatedRead(t.Context(), s)
				}
			})
		}
		wg.Wait()
		s.repoGates.settle("did:plc:c", errRepoUnsettled)
		s.repoGates.settle("did:plc:c", errRepoUnsettled)
		s.repoGates.settle("did:plc:c", nil)
		s.repoGates.settle("did:plc:c", nil)
		if n := len(s.repoGates.gates); n != 0 {
			t.Errorf("%d gates are kept", n)
		}
	})
}
